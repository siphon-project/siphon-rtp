//! `pre_proc_fx`, last part: resampling to the other core rates (16 / 25.6 / 32 kHz), the
//! pre-emphasis and memory scaling at that rate, the repeated LP analysis for the 16 kHz ACELP
//! core, the MODE2 switching decision and the updates of the memories.

use super::mode2::{mode2_scale_weighted_speech, mode2_switching};
use super::{is_mode1, PreProcFrame, Work, FRAME, INP_MEM};
use crate::evs::cnst::{
    ACELP_LOOK_NS, DELAY_FIR_RESAMPL_NS, FRAME_NO_DATA, GAMMA16K, INT_FS_16K_FX, L_EXC_MEM,
    L_FRAME, L_FRAME16K, L_FRAME32K, L_INP_MEM, L_LOOK_12K8, L_LOOK_16K, L_Q_MEM, L_SUBFR,
    L_WSP_MEM, M, MODE1, MODE2, NB_SUBFR16K, PREEMPH_FAC_16K, SID_2K40,
};
use crate::evs::com::lerp::lerp;
use crate::evs::com::modif_fs::modify_fs;
use crate::evs::com::tools::{copy_scale_sig, scale_sig, set16};
use crate::evs::com::weight_a::weight_a_subfr;
use crate::evs::enc::analy_lp::analy_lp;
use crate::evs::enc::find_wsp::find_wsp;
use crate::evs::enc::scale_enc::{preemph_scaled, scale_mem_enc};
use crate::evs::enc::state::EncoderState;
use crate::evs::macros::ns2sa_fx2;
use crate::itu::basic_ops::{abs_s, add, l_sub, shl, sub};
use crate::CodecError;

/// `L_WSP_MEM` as an index.
const WSP_MEM: usize = L_WSP_MEM as usize;
/// `L_FRAME16k` as an index.
const FRAME16K: usize = L_FRAME16K as usize;
/// `L_FRAME32k` as an index.
const FRAME32K: usize = L_FRAME32K as usize;

/// The 12.8 kHz input and weighted speech buffers are done; produce the 16 kHz ones, redo the LP
/// analysis at 16 kHz when the core runs there and update the memories.
pub(super) fn resample_and_update(
    st: &mut EncoderState,
    frame: &mut PreProcFrame,
    w: &mut Work,
) -> Result<(), CodecError> {
    // sr_core_tmp indicates the ACELP sampling rate for MODE2, 16 kHz for MODE1
    let mut sr_core_tmp = st.sr_core.max(i32::from(INT_FS_16K_FX));
    if is_mode1(st) {
        sr_core_tmp = i32::from(INT_FS_16K_FX);
    }
    let mut l_frame_tmp = st.l_frame.max(L_FRAME16K);
    if is_mode1(st) {
        l_frame_tmp = L_FRAME16K;
    }
    // lookahead at other sampling rate (16kHz, 25.5kHz, 32kHz)
    w.l_look = ns2sa_fx2(sr_core_tmp, ACELP_LOOK_NS);
    // At a 32 kHz core (TCX only) the lookahead is longer than the memory in front of the new
    // samples: the reference's `inp_16k` then points before `old_inp_16k` and is never read (only
    // the ACELP and the 16 kHz LP analysis use it), so the index is clamped.
    let inp_16k_at = INP_MEM.saturating_sub(w.l_look as usize);

    // Note: The memory has been rescaled at the beginning of the function
    frame.old_inp_16k[..INP_MEM].copy_from_slice(&st.old_inp_16k);

    resample_input(st, frame, w, sr_core_tmp);

    if l_sub(sr_core_tmp, 16000) == 0 {
        // save input resampled at 16kHz, non-preemhasised
        frame
            .new_inp_resamp16k
            .copy_from_slice(&frame.old_inp_16k[INP_MEM..INP_MEM + FRAME16K]);
    } else if l_sub(sr_core_tmp, 16000) > 0 {
        // reset the buffer, the signal is needed for WB BWEs
        set16(&mut frame.new_inp_resamp16k, 0, L_FRAME16K);
    }

    preemph_and_scale_16k(st, frame, w, sr_core_tmp, l_frame_tmp);

    // Core-encoder memories scaling
    w.q_exp = sub(frame.q_new, st.prev_q_new);
    w.q_wsp_exp = add(w.q_exp, w.shift_exp);
    scale_mem_enc(
        w.q_exp,
        &mut frame.old_inp_16k,
        &mut st.lp_dmem.old_exc,
        &mut st.old_bwe_exc,
        &mut st.lp_dmem.mem_w0,
        &mut st.lp_dmem.mem_syn,
        &mut st.lp_dmem.mem_syn2,
        &mut st.mem_deemp_pre_q,
        &mut st.last_exc_dct_in,
        &mut st.old_input_lp,
    );

    // Redo LP analysis at 16kHz if ACELP@16k core was selected, update buffers
    if acelp_16k_core(st, true) {
        redo_lp_at_16k(st, frame, w, inp_16k_at)?;
    } else {
        update_buffers_12k8(st, frame, w);
    }

    let mut excitation_max_test: i16 = -32768;
    for &sample in &st.lp_dmem.old_exc[..L_EXC_MEM as usize] {
        excitation_max_test = abs_s(sample).max(excitation_max_test);
    }
    if sub(excitation_max_test, 8192) > 0 && frame.shift == 0 {
        excitation_max_test = 1;
        frame.shift = -1;
        st.old_wsp_shift = -1;
        scale_sig(&mut w.old_wsp, L_WSP_MEM + L_FRAME + L_LOOK_12K8, -1);
    } else {
        excitation_max_test = 0;
    }

    mode2_scale_weighted_speech(st, w.q_wsp_exp, excitation_max_test);

    // ACELP/TCX20/HQ Switching Decision
    if sub(st.codec_mode, MODE2) == 0 {
        mode2_switching(st, frame, w)?;
    }

    update_memories(st, frame, w, sr_core_tmp, l_frame_tmp, inp_16k_at);
    Ok(())
}

/// The ACELP core runs at 16 kHz in the frame (the two conditions of the reference differ in the
/// core bit rate test: `core_brate != NO_DATA || != SID` for the scaling, `&&` for the LP
/// analysis).
fn acelp_16k_core(st: &EncoderState, lp_analysis: bool) -> bool {
    let not_no_data = l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) != 0;
    let not_sid = l_sub(st.core_brate, i32::from(SID_2K40)) != 0;
    let active = if lp_analysis {
        not_no_data && not_sid
    } else {
        not_no_data || not_sid
    };
    ((st.tcxonly == 0 || !active)
        && sub(st.l_frame, L_FRAME16K) == 0
        && sub(st.codec_mode, MODE2) == 0)
        || (sub(st.l_frame, L_FRAME16K) == 0 && sub(st.codec_mode, MODE1) == 0)
}

/// Change the sampling frequency to 16/25.6/32 kHz.
fn resample_input(st: &mut EncoderState, frame: &mut PreProcFrame, w: &Work, sr_core_tmp: i32) {
    let input_frame = w.input_frame as usize;
    let delay = ns2sa_fx2(st.input_fs, DELAY_FIR_RESAMPL_NS);
    let delay_samples = delay as usize;
    let new_inp_16k = &mut frame.old_inp_16k[INP_MEM..];

    if l_sub(st.input_fs, sr_core_tmp) == 0 {
        // no resampling needed, only delay adjustement to account for the FIR resampling delay
        // Input in Q0 -> Output in Q-1 to mimic the resampling filter
        copy_scale_sig(&st.mem_decim16k[delay_samples..], new_inp_16k, delay, -1);
        copy_scale_sig(
            &w.signal_in,
            &mut new_inp_16k[delay_samples..],
            w.input_frame.wrapping_sub(delay),
            -1,
        );
        // memory still in Q0
        let start = input_frame - 2 * delay_samples;
        st.mem_decim16k[..2 * delay_samples]
            .copy_from_slice(&w.signal_in[start..start + 2 * delay_samples]);
    } else if l_sub(st.input_fs, 32000) == 0 || l_sub(st.input_fs, 48000) == 0 {
        modify_fs(
            &w.signal_in,
            w.input_frame,
            st.input_fs,
            new_inp_16k,
            sr_core_tmp,
            &mut st.mem_decim16k,
            0,
        );
    } else {
        // keep memories up-to-date in case of bit-rate switching: no resampling needed, only
        // delay adjustement to account for the FIR resampling delay
        new_inp_16k[..delay_samples]
            .copy_from_slice(&st.mem_decim16k[delay_samples..2 * delay_samples]);
        new_inp_16k[delay_samples..input_frame]
            .copy_from_slice(&w.signal_in[..input_frame - delay_samples]);
        let start = input_frame - 2 * delay_samples;
        st.mem_decim16k[..2 * delay_samples]
            .copy_from_slice(&w.signal_in[start..start + 2 * delay_samples]);
    }
}

/// Fixed pre-emphasis of the 16 kHz signal and the scaling of the signal and memories to the
/// common `Q_new`.
fn preemph_and_scale_16k(
    st: &mut EncoderState,
    frame: &mut PreProcFrame,
    w: &mut Work,
    sr_core_tmp: i32,
    l_frame_tmp: i16,
) {
    let last_sample = INP_MEM + l_frame_tmp as usize - 1;
    if (st.tcxonly == 0 || is_mode1(st)) && l_sub(st.input_fs, 8000) > 0 {
        st.mem_preemph_enc = shl(frame.old_inp_16k[last_sample], 1);
    }

    if l_sub(st.input_fs, 8000) > 0 && l_sub(sr_core_tmp, 16000) == 0 {
        preemph_scaled(
            &mut frame.old_inp_16k[INP_MEM..],
            &mut w.q_new_16k,
            &mut st.mem_preemph16k,
            &mut st.q_max_16k,
            PREEMPH_FAC_16K,
            0,
            1,
            L_Q_MEM,
            L_FRAME16K,
            st.last_coder_type,
            1,
        );
    } else if l_sub(st.input_fs, 8000) > 0 {
        // keep memory up-to-date in case of bit-rate switching
        st.mem_preemph16k = frame.old_inp_16k[last_sample];
    }

    if acelp_16k_core(st, false) {
        frame.q_new = w.q_new_16k;
    } else if l_sub(st.input_fs, 8000) > 0 && l_sub(sr_core_tmp, 16000) == 0 {
        scale_sig(
            &mut frame.old_inp_16k[INP_MEM..],
            L_FRAME16K,
            sub(frame.q_new, w.q_new_16k),
        );
    }
}

/// Redo the LP analysis at 16 kHz (ACELP@16k core) and update the signal buffers.
fn redo_lp_at_16k(
    st: &mut EncoderState,
    frame: &mut PreProcFrame,
    w: &mut Work,
    inp_16k_at: usize,
) -> Result<(), CodecError> {
    // update signal buffers
    st.buf_speech_enc[FRAME16K..2 * FRAME16K].copy_from_slice(&frame.new_inp_resamp16k);
    scale_sig(&mut st.buf_speech_enc[FRAME16K..], L_FRAME16K, 1);
    st.buf_speech_enc_pe[FRAME16K..2 * FRAME16K]
        .copy_from_slice(&frame.old_inp_16k[INP_MEM..INP_MEM + FRAME16K]);
    if w.q_exp != 0 {
        scale_sig(
            &mut st.buf_speech_enc_pe,
            add(st.encoder_past_samples_enc, st.encoder_lookahead_enc),
            w.q_exp,
        );
        scale_sig(std::slice::from_mut(&mut st.mem_wsp_enc), 1, w.q_exp);
    }

    // LPC analysis
    if sub(st.last_l_frame, L_FRAME) == 0 && sub(st.codec_mode, MODE1) == 0 {
        // this is just an approximation, but it is sufficient
        st.lspold_enc = st.lsp_old1;
    }

    analy_lp(
        &frame.old_inp_16k,
        inp_16k_at,
        L_FRAME16K,
        w.l_look,
        &mut frame.ener,
        &mut frame.a,
        &mut frame.eps_p_h,
        &mut frame.eps_p_l,
        &mut frame.lsp_new,
        &mut frame.lsp_mid,
        &mut st.lspold_enc,
        &frame.pitch,
        &frame.voicing,
        16000,
        frame.q_new,
        &mut frame.q_r,
    );

    // Compute Weighted Input
    if sub(st.codec_mode, MODE2) == 0 {
        let wspeech_enc = st.wspeech_enc;
        find_wsp(
            &frame.a,
            &st.buf_speech_enc_pe,
            st.speech_enc_pe,
            &mut st.buf_wspeech_enc[wspeech_enc..],
            &mut st.mem_wsp_enc,
            PREEMPH_FAC_16K,
            L_FRAME16K,
            L_LOOK_16K,
            L_SUBFR,
            &mut frame.aw,
            st.gamma,
            st.nb_subfr,
        );

        // This need to be harmonized with MODE2
        scale_sig(
            &mut st.buf_wspeech_enc[wspeech_enc..],
            L_FRAME16K + L_LOOK_16K,
            frame.shift,
        );
    } else {
        weight_a_subfr(NB_SUBFR16K, &frame.a, &mut frame.aw, GAMMA16K, M);
    }
    Ok(())
}

/// Update the signal buffers when the core runs at 12.8 kHz.
fn update_buffers_12k8(st: &mut EncoderState, frame: &PreProcFrame, w: &Work) {
    let l_frame = st.l_frame as usize;
    st.buf_speech_enc_pe[l_frame..l_frame + FRAME]
        .copy_from_slice(&frame.old_inp_12k8[INP_MEM..INP_MEM + FRAME]);
    st.buf_speech_enc
        .copy_within(FRAME32K..FRAME32K + FRAME, l_frame);

    if st.tcxonly == 0 {
        let at = l_frame + L_SUBFR as usize;
        let length = FRAME + L_LOOK_12K8 as usize;
        st.buf_wspeech_enc[at..at + length].copy_from_slice(&w.old_wsp[WSP_MEM..WSP_MEM + length]);
    }
    if sub(st.codec_mode, MODE2) == 0 && st.tcxonly == 0 && w.q_exp != 0 {
        scale_sig(
            &mut st.buf_speech_enc_pe,
            add(st.encoder_past_samples_enc, st.encoder_lookahead_enc),
            w.q_exp,
        );
        scale_sig(std::slice::from_mut(&mut st.mem_wsp_enc), 1, w.q_exp);
    }
}

/// Updates of the old weighted speech, input and per-band energy memories and the pointer to the
/// current frame for the ACELP core.
fn update_memories(
    st: &mut EncoderState,
    frame: &mut PreProcFrame,
    w: &Work,
    sr_core_tmp: i32,
    l_frame_tmp: i16,
    inp_16k_at: usize,
) {
    // update old weighted speech buffer - for OL pitch analysis
    st.old_wsp
        .copy_from_slice(&w.old_wsp[FRAME..FRAME + WSP_MEM]);

    // update old input signal buffer
    st.old_inp_12k8
        .copy_from_slice(&frame.old_inp_12k8[FRAME..FRAME + INP_MEM]);

    // update old input signal @16kHz buffer
    if l_sub(st.input_fs, 8000) > 0 && l_sub(sr_core_tmp, 16000) == 0 {
        let at = l_frame_tmp as usize;
        st.old_inp_16k
            .copy_from_slice(&frame.old_inp_16k[at..at + INP_MEM]);
    } else if l_sub(st.input_fs, 8000) > 0 {
        lerp(
            &st.old_inp_12k8[INP_MEM - INP_MEM * 4 / 5..],
            &mut st.old_inp_16k,
            L_INP_MEM,
            L_INP_MEM * 4 / 5,
        );
        scale_sig(&mut st.old_inp_16k, L_INP_MEM, sub(frame.q_new, st.q_old));
    }

    if l_sub(sr_core_tmp, 16000) == 0 && st.tcxonly != 0 && sub(st.codec_mode, MODE2) == 0 {
        // copy input resampled at 16kHz, non-preemhasised
        frame.old_inp_16k[INP_MEM..INP_MEM + FRAME16K].copy_from_slice(&frame.new_inp_resamp16k);
    }

    // update of old per-band energy spectrum
    st.enr_o
        .copy_from_slice(&frame.fr_bands[crate::evs::cnst::NB_BANDS as usize..]);

    // set the pointer of the current frame for the ACELP core
    frame.inp_is_16k = true;
    frame.inp_at = inp_16k_at;
    if sub(st.l_frame, L_FRAME) == 0 {
        frame.inp_is_16k = false;
        // inp_12k8 = new_inp_12k8 - L_LOOK_12k8
        frame.inp_at = INP_MEM - L_LOOK_12K8 as usize;
    }
}
