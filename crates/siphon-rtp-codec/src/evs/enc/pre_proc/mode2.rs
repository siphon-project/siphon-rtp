//! `pre_proc_fx`, the MODE2 / TCX branches: the switch from MODE1 on a TCX_20_CORE decision and
//! the ACELP / TCX20 / HQ switching decision. Reached only through functions no bundle has ported
//! (`SetModeIndex`, `core_acelp_tcx20_switching`, `mdct_classifier_fx`, `MDCT_selector`);
//! [`super::unsupported_configuration`] refuses native MODE2 frames before they get here.

use super::{PreProcFrame, Work};
use crate::evs::cnst::{
    ACELP_LOOK_NS, FB, FRAME_NO_DATA, GAMMA1, GAMMA16K, GENERIC, HQ_CORE, INACTIVE, L_SUBFR, MODE1,
    MODE2, PREEMPH_FAC, PREEMPH_FAC_16K, SID_2K40, SWB, TCX_20_CORE,
};
use crate::evs::com::basop_util::imult1616;
use crate::evs::com::core_com_config::{get_core_samplerate_mode2, get_igf_present};
use crate::evs::com::tools::scale_sig;
use crate::evs::enc::core_enc_ol::{core_acelp_tcx20_switching, SwitchingInput};
use crate::evs::enc::mdct_classifier::mdct_classifier;
use crate::evs::enc::mdct_selector::{mdct_selector, mdct_selector_reset};
use crate::evs::enc::setmodeindex::set_mode_index;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::transient_detection::set_tcx_mode_info;
use crate::evs::macros::ns2sa_fx2;
use crate::itu::basic_ops::{add, extract_l, l_add, l_shr, l_sub, shr, sub};
use crate::itu::stl2009::mpy_32_16_ss;
use crate::CodecError;

/// Switch to MODE2 after the decision matrix chose TCX_20_CORE.
pub(super) fn mode2_core_switch(
    st: &mut EncoderState,
    frame: &mut PreProcFrame,
    _w: &mut Work,
) -> Result<(), CodecError> {
    st.codec_mode = MODE2;
    if sub(st.last_codec_mode, MODE1) == 0 {
        let last_total_brate = l_add(st.last_total_brate, 0);
        st.last_total_brate = -1;
        set_mode_index(st, st.total_brate, st.bwidth, frame.shift);
        st.last_total_brate = last_total_brate;
    } else {
        set_mode_index(st, st.total_brate, st.bwidth, frame.shift);
        st.sr_core = get_core_samplerate_mode2(st.total_brate, st.bwidth, st.rf_mode);

        let (l_tmp, _lsb) = mpy_32_16_ss(st.sr_core, 5243); // 5243 is 1/50 in Q18. (0+18-15=3)
        st.l_frame = extract_l(l_shr(l_tmp, 3)); // Q0
        st.encoder_lookahead_enc = ns2sa_fx2(st.sr_core, ACELP_LOOK_NS);
        st.encoder_past_samples_enc = shr(imult1616(st.l_frame, 9), 4);

        if l_sub(st.sr_core, 12800) == 0 {
            st.preemph_fac = PREEMPH_FAC;
            st.gamma = GAMMA1;
        } else {
            st.preemph_fac = PREEMPH_FAC_16K;
            st.gamma = GAMMA16K;
        }

        st.igf = i16::from(get_igf_present(st.total_brate, st.bwidth, st.rf_mode));
    }

    frame.coder_type = st.coder_type_raw;

    if frame.vad_flag == 0 {
        frame.coder_type = INACTIVE;
    } else if sub(frame.coder_type, GENERIC) > 0 {
        frame.coder_type = GENERIC;
    }

    st.mdct_sw = MODE1;
    Ok(())
}

/// The scaling of the weighted speech buffer of MODE2 (after the 16 kHz / 12.8 kHz buffers are
/// updated).
pub(super) fn mode2_scale_weighted_speech(
    st: &mut EncoderState,
    q_wsp_exp: i16,
    excitation_max_test: i16,
) {
    if sub(st.codec_mode, MODE2) == 0 && st.tcxonly == 0 {
        if q_wsp_exp != 0 {
            scale_sig(&mut st.buf_wspeech_enc, add(st.l_frame, L_SUBFR), q_wsp_exp);
        }
        if sub(excitation_max_test, 1) == 0 {
            scale_sig(
                &mut st.buf_wspeech_enc,
                add(
                    add(add(st.l_frame, L_SUBFR), st.l_frame),
                    st.encoder_lookahead_enc,
                ),
                -1,
            );
        }
    }
}

/// ACELP / TCX20 / HQ switching decision and the TCX mode decision (MODE2).
pub(super) fn mode2_switching(
    st: &mut EncoderState,
    frame: &mut PreProcFrame,
    w: &mut Work,
) -> Result<(), CodecError> {
    if l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) != 0
        && l_sub(st.core_brate, i32::from(SID_2K40)) != 0
        && st.tcxonly == 0
    {
        core_acelp_tcx20_switching(
            st,
            &mut frame.pitch,
            &mut w.pitch_fr,
            &mut w.voicing_fr,
            &frame.lsp_mid,
            &SwitchingInput {
                vad_flag: frame.vad_flag,
                sp_aud_decision0: w.sp_aud_decision0,
                non_sta_x: w.non_sta_x,
                curr_flatness: w.curr_flatness,
                stab_fac: w.stab_fac,
                q_new: frame.q_new,
                shift: frame.shift,
            },
        )?;
    }

    if sub(st.mdct_sw_enable, MODE2) == 0 && st.rf_mode == 0 {
        if sub(st.core, TCX_20_CORE) == 0 {
            // Switching only possible from TCX_20 frames, not from TCX_10 frames
            // Select MDCT Core
            if (sub(st.bwidth, SWB) == 0 || sub(st.bwidth, FB) == 0)
                && l_sub(st.total_brate, 24400) == 0
            {
                st.core = mdct_classifier(
                    &w.fft_buff,
                    st,
                    frame.vad_flag,
                    &w.ener_buffer,
                    sub(w.ener_buffer_exp, 31),
                );
            }
            if l_sub(st.total_brate, 16400) == 0 && sub(st.bwidth, FB) != 0 {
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

        // Do the switching that was decided in the MDCT selector
        if sub(st.core, HQ_CORE) == 0 {
            st.codec_mode = MODE1;
            st.mdct_sw = MODE2;
        } else if sub(st.last_codec_mode, MODE1) == 0 && sub(st.last_core, HQ_CORE) == 0 {
            let l_frame_old = st.last_l_frame;
            st.last_l_frame = st.l_frame;
            set_mode_index(st, st.total_brate, st.bwidth, frame.shift);
            st.last_l_frame = l_frame_old;
        }
    }

    // TCX mode decision
    set_tcx_mode_info(st);
    Ok(())
}
