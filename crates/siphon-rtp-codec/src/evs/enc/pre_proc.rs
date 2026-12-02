//! TS 26.442 `lib_enc/pre_proc_fx.c`: the pre-processing of a frame (spectral analysis, voice
//! activity detection, LP analysis, open-loop pitch, signal classification, selection of the
//! technology and of the internal sampling rate, resampling to the ACELP rate).
//!
//! The reference passes about forty arguments; here the buffers `evs_enc_fx` declares for the
//! frame live in a caller-owned [`PreProcFrame`] (same names, snake-cased), and the reference's
//! `input_frame`, `signal_in` (always `st->input`) and `old_exc` (always `st->LPDmem.old_exc`) are
//! read from the state.
//!
//! Branches that reach a function no bundle has ported yet (MODE2 / TCX, channel-aware mode,
//! SC-VBR, the MDCT core selectors, the FD-CNG first-SID adjustment) return
//! `CodecError::Unsupported` naming it. [`unsupported_configuration`] refuses those frames before
//! the state is touched (the checks look at the configuration the reference would act on); the
//! call sites of the missing functions return the same error if a frame ever gets that far.

mod classify;
mod front;
mod mode2;
mod pitch;
mod resample;

use crate::evs::cnst::{
    ACELP_13K20, ACELP_24K40, ACELP_32K, L_EXC_MEM, L_FRAME, L_FRAME16K, L_FRAME48K, L_INP,
    L_INP_12K8, L_INP_MEM, L_WSP, M, MODE1, MODE2, NB_BANDS, NB_SUBFR16K, VOIC_BINS,
};
use crate::evs::com::cldfb::CLDFB_ROW;
use crate::evs::dec::state::CldfbScaleFactor;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{l_sub, sub};
use crate::CodecError;

/// `CLDFB_NO_COL_MAX x CLDFB_NO_CHANNELS_MAX` subband buffer.
pub type CldfbSlots = crate::evs::enc::subband_fft::CldfbSlots;

/// The buffers `evs_enc_fx` declares around `pre_proc_fx` and passes to it: the scratch input
/// buffers, the analysis results and the decisions of one frame. Large, keep it on the heap.
#[derive(Clone)]
pub struct PreProcFrame {
    /// `old_inp_12k8`: the input signal at 12.8 kHz (`L_INP_MEM` old samples, then the frame).
    pub old_inp_12k8: [i16; L_INP_12K8 as usize],
    /// `old_inp_16k`: the input signal at 16 kHz (`L_INP_MEM` old samples, then the frame; for a
    /// narrow-band input only the samples the reference writes, see [`PreProcFrame::inp`]).
    pub old_inp_16k: [i16; L_INP as usize],
    /// `inp`: the current frame's input for the ACELP core is `old_inp_16k[inp_at..]` when
    /// `inp_is_16k`, else `old_inp_12k8[inp_at..]`.
    pub inp_is_16k: bool,
    pub inp_at: usize,
    /// `sp_aud_decision1`: first stage speech / music classification.
    pub sp_aud_decision1: i16,
    /// `sp_aud_decision2`: second stage speech / music classification.
    pub sp_aud_decision2: i16,
    /// `fr_bands`: energy in frequency bands.
    pub fr_bands: [i32; 2 * NB_BANDS as usize],
    pub vad_flag: i16,
    pub local_vad: i16,
    /// `Etot`: total energy.
    pub etot: i16,
    /// `ener`: residual energy from Levinson-Durbin.
    pub ener: i32,
    /// `pitch`: open-loop pitch values for quantisation.
    pub pitch: [i16; 3],
    /// `voicing`: open-loop maximum normalised correlation.
    pub voicing: [i16; 3],
    /// `A`: A(z) unquantised for the subframes.
    pub a: [i16; NB_SUBFR16K as usize * (M as usize + 1)],
    /// `Aw`: weighted A(z) unquantised for the subframes.
    pub aw: [i16; NB_SUBFR16K as usize * (M as usize + 1)],
    pub eps_p_h: [i16; M as usize + 1],
    pub eps_p_l: [i16; M as usize + 1],
    /// `epsP`: LP prediction errors.
    pub eps_p: [i32; M as usize + 1],
    /// `lsp_new`: LSPs at the end of the frame.
    pub lsp_new: [i16; M as usize],
    /// `lsp_mid`: LSPs in the middle of the frame.
    pub lsp_mid: [i16; M as usize],
    pub coder_type: i16,
    /// `sharpFlag`: formant sharpening flag.
    pub sharp_flag: i16,
    pub vad_hover_flag: i16,
    /// `hq_core_type`: HQ core type (-1 when the core is not HQ, set by the caller before the
    /// call to -1 in the reference; `pre_proc` leaves it untouched when MODE1 selection is not
    /// run).
    pub hq_core_type: i16,
    /// `attack_flag`: attack encoded by the AC mode (GSC).
    pub attack_flag: i16,
    /// `new_inp_resamp16k`: new input signal at 16 kHz, not pre-emphasised, for the WB TBE / BWE.
    pub new_inp_resamp16k: [i16; L_FRAME16K as usize],
    /// `Voicing_flag`: voicing flag for HQ FEC.
    pub voicing_flag: i16,
    /// `realBuffer` / `imagBuffer`: the CLDFB analysis of the frame.
    pub real_buffer: CldfbSlots,
    pub imag_buffer: CldfbSlots,
    /// `cldfbScale`
    pub cldfb_scale: CldfbScaleFactor,
    pub q_new: i16,
    /// `shift`: in, the weighted speech shift of the last frame (`st->old_wsp_shift`); out, the
    /// shift of this frame.
    pub shift: i16,
    /// `Q_r`: scaling of the LP analysis autocorrelation.
    pub q_r: [i16; 2],
}

impl PreProcFrame {
    /// Everything zero, `hq_core_type` -1 as `evs_enc_fx` initialises it.
    #[must_use]
    pub fn zeroed() -> Self {
        Self {
            old_inp_12k8: [0; L_INP_12K8 as usize],
            old_inp_16k: [0; L_INP as usize],
            inp_is_16k: false,
            inp_at: 0,
            sp_aud_decision1: 0,
            sp_aud_decision2: 0,
            fr_bands: [0; 2 * NB_BANDS as usize],
            vad_flag: 0,
            local_vad: 0,
            etot: 0,
            ener: 0,
            pitch: [0; 3],
            voicing: [0; 3],
            a: [0; NB_SUBFR16K as usize * (M as usize + 1)],
            aw: [0; NB_SUBFR16K as usize * (M as usize + 1)],
            eps_p_h: [0; M as usize + 1],
            eps_p_l: [0; M as usize + 1],
            eps_p: [0; M as usize + 1],
            lsp_new: [0; M as usize],
            lsp_mid: [0; M as usize],
            coder_type: 0,
            sharp_flag: 0,
            vad_hover_flag: 0,
            hq_core_type: -1,
            attack_flag: 0,
            new_inp_resamp16k: [0; L_FRAME16K as usize],
            voicing_flag: 0,
            real_buffer: [[0; CLDFB_ROW]; 16],
            imag_buffer: [[0; CLDFB_ROW]; 16],
            cldfb_scale: CldfbScaleFactor::zeroed(),
            q_new: 0,
            shift: 0,
            q_r: [0; 2],
        }
    }

    /// The frame's input signal for the ACELP core (`*inp` of the reference), to the end of its
    /// buffer.
    #[must_use]
    pub fn inp(&self) -> &[i16] {
        if self.inp_is_16k {
            &self.old_inp_16k[self.inp_at..]
        } else {
            &self.old_inp_12k8[self.inp_at..]
        }
    }
}

/// The scratch variables `pre_proc_fx` keeps from one stage to the next.
pub(crate) struct Work {
    /// `signal_in`: a copy of the frame's new samples (`st->input`), so the state can be borrowed
    /// mutably next to it.
    signal_in: [i16; L_FRAME48K as usize],
    input_frame: i16,
    /// `old_wsp`: the weighted speech buffer, `L_WSP_MEM` old samples then the frame.
    old_wsp: [i16; L_WSP as usize],
    /// `L_look`: look-ahead length of the rate being analysed.
    l_look: i16,
    pitch_fr: [i16; 4],
    voicing_fr: [i16; 4],
    lf_e: [i32; 2 * VOIC_BINS as usize],
    tmp_n: [i32; NB_BANDS as usize],
    tmp_e: [i32; NB_BANDS as usize],
    ee: [i32; 2],
    hp_e: [i32; 2],
    ps: [i32; 128],
    fft_buff: [i16; 2 * crate::evs::cnst::L_FFT as usize],
    scale_fac: [i16; 2],
    lsf_new: [i16; M as usize],
    ener_buffer: [i32; crate::evs::cnst::CLDFB_NO_CHANNELS_MAX as usize],
    ener_buffer_exp: i16,
    real_buffer16: [[i16; CLDFB_ROW]; 16],
    imag_buffer16: [[i16; CLDFB_ROW]; 16],
    corr_shift: i16,
    rel_e: i16,
    loc_harm: i16,
    cor_map_sum: i16,
    sp_div: i16,
    q_sp_div: i16,
    q_esp: i16,
    local_vad_he_sad: i16,
    snr_sum_he: i16,
    vad_flag_cldfb: i16,
    vad_flag_dtx: i16,
    old_cor: i16,
    uc_clas: i16,
    noisy_speech_ho: i16,
    clean_speech_ho: i16,
    nb_speech_ho: i16,
    non_sta_x: i16,
    q_exp: i16,
    q_wsp_exp: i16,
    q_new_16k: i16,
    shift_exp: i16,
    le_min_scaled: i32,
    cldfb_addition: i16,
    high_lpn_flag: i16,
    flag_spitch: i16,
    sp_floor: i16,
    sp_aud_decision0: i16,
    last_core_orig: i16,
    /// `stab_fac`, read by `core_acelp_tcx20_switching` (MODE2, not ported).
    #[allow(dead_code)]
    stab_fac: i16,
}

impl Work {
    fn new(input_frame: i16) -> Self {
        Self {
            signal_in: [0; L_FRAME48K as usize],
            input_frame,
            old_wsp: [0; L_WSP as usize],
            l_look: 0,
            pitch_fr: [0; 4],
            voicing_fr: [0; 4],
            lf_e: [0; 2 * VOIC_BINS as usize],
            tmp_n: [0; NB_BANDS as usize],
            tmp_e: [0; NB_BANDS as usize],
            ee: [0; 2],
            hp_e: [0; 2],
            ps: [0; 128],
            fft_buff: [0; 2 * crate::evs::cnst::L_FFT as usize],
            scale_fac: [0; 2],
            lsf_new: [0; M as usize],
            ener_buffer: [0; crate::evs::cnst::CLDFB_NO_CHANNELS_MAX as usize],
            ener_buffer_exp: 0,
            real_buffer16: [[0; CLDFB_ROW]; 16],
            imag_buffer16: [[0; CLDFB_ROW]; 16],
            corr_shift: 0,
            rel_e: 0,
            loc_harm: 0,
            cor_map_sum: 0,
            sp_div: 0,
            q_sp_div: 0,
            q_esp: 0,
            local_vad_he_sad: 0,
            snr_sum_he: 0,
            vad_flag_cldfb: 0,
            vad_flag_dtx: 0,
            old_cor: 0,
            uc_clas: 0,
            noisy_speech_ho: 0,
            clean_speech_ho: 0,
            nb_speech_ho: 0,
            non_sta_x: 0,
            q_exp: 0,
            q_wsp_exp: 0,
            q_new_16k: 0,
            shift_exp: 0,
            le_min_scaled: 0,
            cldfb_addition: 0,
            high_lpn_flag: 0,
            flag_spitch: 0,
            sp_floor: 0,
            sp_aud_decision0: 0,
            last_core_orig: 0,
            stab_fac: 0,
        }
    }
}

/// The reference function `function` is not ported yet (a later bundle does): reaching its call
/// is an error, never a skipped step.
pub(crate) fn unported(function: &'static str) -> Result<(), CodecError> {
    Err(CodecError::Unsupported(function))
}

/// The value-returning variant of [`unported`].
pub(crate) fn unported_value(function: &'static str) -> Result<i16, CodecError> {
    Err(CodecError::Unsupported(function))
}

const NEEDS_SET_MODE_INDEX: &str =
    "pre_proc_fx in MODE2 or with channel-aware mode needs SetModeIndex, core_acelp_tcx20_switching, mdct_classifier_fx and MDCT_selector, which are not ported";
const NEEDS_ADJUST_FIRST_SID: &str =
    "pre_proc_fx with DTX needs AdjustFirstSID (lib_enc/fd_cng_enc.c), which is not ported";
const NEEDS_SET_PPP_MODE: &str =
    "pre_proc_fx with SC-VBR needs set_ppp_mode_fx (lib_enc/ppp_enc_fx.c), which is not ported";
const NEEDS_MDCT_SELECTORS: &str =
    "pre_proc_fx at 13.2 and 32 kbit/s needs MDCT_selector and mdct_classifier_fx, which are not ported";

/// `Ok` when every branch `pre_proc_fx` can take for the configuration in `st` is ported; the
/// error names the first missing reference function. Reads the state only.
///
/// What it covers, by the configuration the reference tests: MODE2 and channel-aware mode
/// (`SetModeIndex`, `core_acelp_tcx20_switching`, the TCX20 switch), SC-VBR (`set_ppp_mode_fx`),
/// DTX with the FD-CNG instance (`AdjustFirstSID`), and the two bit rates at which the HQ core
/// decision runs `MDCT_selector` (13.2 kbit/s) or `mdct_classifier_fx` (32 kbit/s).
pub fn unsupported_configuration(st: &EncoderState) -> Result<(), CodecError> {
    if sub(st.codec_mode, MODE2) == 0 || st.opt_rf_on != 0 {
        return Err(CodecError::Unsupported(NEEDS_SET_MODE_INDEX));
    }
    if st.opt_dtx_on != 0 && st.h_fd_cng_enc.is_some() {
        return Err(CodecError::Unsupported(NEEDS_ADJUST_FIRST_SID));
    }
    if st.opt_sc_vbr != 0 {
        return Err(CodecError::Unsupported(NEEDS_SET_PPP_MODE));
    }
    if l_sub(st.total_brate, i32::from(ACELP_13K20)) == 0
        || l_sub(st.total_brate, i32::from(ACELP_32K)) == 0
    {
        return Err(CodecError::Unsupported(NEEDS_MDCT_SELECTORS));
    }
    Ok(())
}

/// `pre_proc_fx`: pre-process the frame in `st.input_buff[st.input..]` (`st.input_frame` samples).
/// The results are in `frame` and the state; `frame.shift` holds `st.old_wsp_shift` on entry, as
/// `evs_enc_fx` sets it.
///
/// # Errors
/// [`CodecError::Unsupported`] naming the reference function of a branch that is not ported (see
/// the module), before the state is touched when the configuration says so; `Malformed` for a
/// state without the CLDFB filter bank or FD-CNG instance the reference dereferences.
pub fn pre_proc(st: &mut EncoderState, frame: &mut PreProcFrame) -> Result<(), CodecError> {
    unsupported_configuration(st)?;
    // the filter bank and the FD-CNG instance the reference dereferences
    if st.cldfb_ana_fx.is_none() || st.h_fd_cng_enc.is_none() {
        return Err(CodecError::Malformed(
            "pre_proc_fx needs the CLDFB analysis filter bank and the FD-CNG instance",
        ));
    }

    let input_frame = st.input_frame;
    let mut w = Box::new(Work::new(input_frame));
    let length = usize::try_from(input_frame)
        .ok()
        .filter(|&length| length <= L_FRAME48K as usize && st.input + length <= st.input_buff.len())
        .ok_or(CodecError::Malformed("input frame length"))?;
    w.signal_in[..length].copy_from_slice(&st.input_buff[st.input..st.input + length]);
    debug_assert!(st.lp_dmem.old_exc.len() == L_EXC_MEM as usize);

    front::front_end(st, frame, &mut w)?;
    pitch::lp_and_pitch(st, frame, &mut w)?;
    classify::classify(st, frame, &mut w)?;
    resample::resample_and_update(st, frame, &mut w)?;
    Ok(())
}

/// `st->codec_mode == MODE1`.
fn is_mode1(st: &EncoderState) -> bool {
    sub(st.codec_mode, MODE1) == 0
}

/// `L_INP_MEM` as an index.
const INP_MEM: usize = L_INP_MEM as usize;
/// The reference's `L_FRAME` as an index.
const FRAME: usize = L_FRAME as usize;
/// `ACELP_24K40` as a bit rate.
const BRATE_24K40: i32 = ACELP_24K40 as i32;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::ACELP_8K00;
    use crate::evs::enc::state::FdCngEnc;

    fn state() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.codec_mode = MODE1;
        st.total_brate = i32::from(crate::evs::cnst::ACELP_7K20);
        st
    }

    fn message(result: Result<(), CodecError>) -> String {
        match result {
            Err(CodecError::Unsupported(function)) => function.to_owned(),
            other => format!("{other:?}"),
        }
    }

    #[test]
    fn a_mode1_acelp_configuration_is_supported() {
        let mut st = state();
        assert!(unsupported_configuration(&st).is_ok());
        st.total_brate = i32::from(ACELP_8K00);
        assert!(unsupported_configuration(&st).is_ok());
    }

    #[test]
    fn mode2_and_channel_aware_mode_name_set_mode_index() {
        let mut st = state();
        st.codec_mode = MODE2;
        assert!(message(unsupported_configuration(&st)).contains("SetModeIndex"));
        st.codec_mode = MODE1;
        st.opt_rf_on = 1;
        assert!(message(unsupported_configuration(&st)).contains("SetModeIndex"));
    }

    #[test]
    fn dtx_with_the_fd_cng_instance_names_adjust_first_sid() {
        let mut st = state();
        st.opt_dtx_on = 1;
        // without the instance the reference does not reach AdjustFirstSID
        assert!(unsupported_configuration(&st).is_ok());
        st.h_fd_cng_enc = Some(Box::new(FdCngEnc::zeroed()));
        assert!(message(unsupported_configuration(&st)).contains("AdjustFirstSID"));
    }

    #[test]
    fn sc_vbr_names_set_ppp_mode() {
        let mut st = state();
        st.opt_sc_vbr = 1;
        assert!(message(unsupported_configuration(&st)).contains("set_ppp_mode_fx"));
    }

    #[test]
    fn the_mdct_selector_rates_name_the_selectors() {
        let mut st = state();
        for rate in [13200, 32000] {
            st.total_brate = rate;
            let text = message(unsupported_configuration(&st));
            assert!(
                text.contains("MDCT_selector") && text.contains("mdct_classifier_fx"),
                "{text}"
            );
        }
    }

    #[test]
    fn an_unsupported_frame_leaves_the_state_untouched() {
        let mut st = state();
        st.opt_sc_vbr = 1;
        st.noise_lev = 1234;
        st.old_inp_12k8[3] = 77;
        let mut frame = Box::new(PreProcFrame::zeroed());
        let result = pre_proc(&mut st, &mut frame);
        assert!(
            matches!(result, Err(CodecError::Unsupported(_))),
            "{result:?}"
        );
        assert_eq!((st.noise_lev, st.old_inp_12k8[3]), (1234, 77));
        assert_eq!(frame.q_new, 0);
    }

    #[test]
    fn a_state_without_the_filter_bank_is_malformed_not_a_panic() {
        let mut st = state();
        let mut frame = Box::new(PreProcFrame::zeroed());
        let result = pre_proc(&mut st, &mut frame);
        assert!(
            matches!(result, Err(CodecError::Malformed(_))),
            "{result:?}"
        );
    }

    #[test]
    fn the_frame_starts_with_no_hq_core_and_selects_the_buffer_inp_points_into() {
        let mut frame = PreProcFrame::zeroed();
        assert_eq!(frame.hq_core_type, -1);
        frame.old_inp_12k8[5] = 12;
        frame.old_inp_16k[7] = 16;
        frame.inp_is_16k = false;
        frame.inp_at = 5;
        assert_eq!(frame.inp()[0], 12);
        frame.inp_is_16k = true;
        frame.inp_at = 7;
        assert_eq!(frame.inp()[0], 16);
        assert_eq!(frame.inp().len(), L_INP as usize - 7);
    }

    #[test]
    fn unported_branches_return_unsupported_with_the_function_name() {
        assert!(matches!(
            unported("SetModeIndex"),
            Err(CodecError::Unsupported("SetModeIndex"))
        ));
        assert!(matches!(
            unported_value("mdct_classifier_fx"),
            Err(CodecError::Unsupported("mdct_classifier_fx"))
        ));
    }
}
