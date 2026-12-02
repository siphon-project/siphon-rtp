//! TS 26.442 `lib_enc/enc_acelp_tcx_main.c`: the main encoding function of the LPD core (MODE2,
//! and the MODE1 frames switched to TCX20).
//!
//! The guided ACELP PLC info is set, then the core coder runs. The TCX-only coder
//! (`core_encode_twodiv`), the ACELP bandwidth-extension excitation of IGF frames
//! (`non_linearity_fx`) and the comfort noise frames (`FdCng_encodeSID`,
//! `generate_comfort_noise_enc`, `core_encode_update_cng`) are not ported: such a frame returns
//! [`CodecError::Unsupported`] naming the function before the state is touched. The ACELP core
//! (with its `old_bwe_exc` buffer) is refused by `core_encode_openloop`.
//!
//! `Overflow` and `Carry`: nothing here reads them.

use crate::evs::cnst::{FRAME_NO_DATA, NL_BUFF_OFFSET, PIT16K_MAX, SID_2K40};
use crate::evs::enc::core_enc_ol::{core_encode_openloop, OpenLoopInput};
use crate::evs::enc::plc_enc_ext::g_plc_enc_info;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::l_sub;
use crate::CodecError;

/// The inputs of `enc_acelp_tcx_main` that are not the state.
pub struct AcelpTcxMainInput<'a> {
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

/// `enc_acelp_tcx_main`: encode the frame with the LPD core.
///
/// # Errors
/// [`CodecError::Unsupported`] for the paths listed in the module.
pub fn enc_acelp_tcx_main(
    st: &mut EncoderState,
    input: &AcelpTcxMainInput<'_>,
) -> Result<(), CodecError> {
    if l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) == 0
        || l_sub(st.core_brate, i32::from(SID_2K40)) == 0
    {
        return Err(CodecError::Unsupported(
            "enc_acelp_tcx_main comfort noise frames need FdCng_encodeSID, generate_comfort_noise_enc and core_encode_update_cng",
        ));
    }
    if st.tcxonly != 0 {
        return Err(CodecError::Unsupported(
            "enc_acelp_tcx_main with a TCX-only core needs core_encode_twodiv",
        ));
    }
    if st.core == crate::evs::cnst::ACELP_CORE && st.igf != 0 {
        return Err(CodecError::Unsupported(
            "enc_acelp_tcx_main with an ACELP core and IGF needs non_linearity_fx",
        ));
    }

    // PLC: [Guided ACELP PLC]
    let (total_brate, bwidth, clas) = (st.total_brate, st.bwidth, st.clas);
    g_plc_enc_info(&mut st.plc_ext, total_brate, bwidth, clas, input.coder_type);

    // Run Core Coder
    core_encode_openloop(
        st,
        &OpenLoopInput {
            coder_type: input.coder_type,
            pitch: input.pitch,
            voicing: input.voicing,
            aw: input.aw,
            lsp_new: input.lsp_new,
            lsp_mid: input.lsp_mid,
            vad_hover_flag: input.vad_hover_flag,
            vad_flag_dtx: input.vad_flag_dtx,
            q_new: input.q_new,
            shift: input.shift,
        },
    )?;

    // Apply non linearity to the SHB excitation: the core is not ACELP with IGF
    st.old_bwe_exc_extended[..NL_BUFF_OFFSET as usize].fill(0);
    st.old_bwe_exc[..PIT16K_MAX as usize * 2].fill(0);
    st.bwe_non_lin_prev_scale = 0;

    // coreSwitching update of MODE1 parameters in the last frame
    st.last_coder_type = input.coder_type;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::TCX_20_CORE;

    fn input(coder_type: i16) -> AcelpTcxMainInput<'static> {
        AcelpTcxMainInput {
            coder_type,
            pitch: &[0; 3],
            voicing: &[0; 3],
            aw: &[0; 85],
            lsp_new: &[0; 16],
            lsp_mid: &[0; 16],
            vad_hover_flag: 0,
            vad_flag_dtx: 0,
            q_new: 0,
            shift: 0,
        }
    }

    #[test]
    fn comfort_noise_and_tcx_only_frames_are_refused_before_the_state_is_touched() {
        let mut st = Box::new(EncoderState::zeroed());
        st.core_brate = i32::from(SID_2K40);
        st.last_coder_type = 3;
        assert!(matches!(
            enc_acelp_tcx_main(&mut st, &input(1)),
            Err(CodecError::Unsupported(text)) if text.contains("FdCng_encodeSID")
        ));
        let mut st = Box::new(EncoderState::zeroed());
        st.core_brate = 13200;
        st.tcxonly = 1;
        assert!(matches!(
            enc_acelp_tcx_main(&mut st, &input(1)),
            Err(CodecError::Unsupported(text)) if text.contains("core_encode_twodiv")
        ));
        assert_eq!(st.last_coder_type, 0);
    }

    #[test]
    fn an_error_of_the_core_coder_leaves_the_coder_type_of_the_last_frame() {
        let mut st = Box::new(EncoderState::zeroed());
        st.core_brate = 13200;
        st.core = TCX_20_CORE;
        st.rf_mode = 1;
        st.old_bwe_exc_extended[0] = 7;
        assert!(enc_acelp_tcx_main(&mut st, &input(2)).is_err());
        assert_eq!(st.last_coder_type, 0);
        assert_eq!(st.old_bwe_exc_extended[0], 7);
    }
}
