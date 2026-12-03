//! TS 26.442 `lib_enc/enc_acelp_tcx_main.c`: the main encoding function of the LPD core (MODE2,
//! and the MODE1 frames switched to TCX20).
//!
//! The guided ACELP PLC info is set, then the core coder runs (`core_encode_openloop`, or
//! `core_encode_twodiv` at the TCX-only rates) and the SHB excitation of an ACELP frame with IGF is
//! made. The comfort noise frames run `FdCng_encodeSID` (SID frames), `generate_comfort_noise_enc`
//! and `core_encode_update_cng` instead.
//!
//! `Overflow` and `Carry`: nothing here reads them.

use crate::evs::cnst::{
    ACELP_CORE, FRAME_NO_DATA, L_FRAME16K, L_FRAME32K, L_SUBFR16K, NL_BUFF_OFFSET, PIT16K_MAX,
    SID_2K40,
};
use crate::evs::com::swb_tbe_com::non_linearity;
use crate::evs::enc::core_enc_2div::core_encode_twodiv;
use crate::evs::enc::core_enc_ol::{core_encode_openloop, OpenLoopBuffers, OpenLoopInput};
use crate::evs::enc::core_enc_updt::core_encode_update_cng;
use crate::evs::enc::fd_cng_enc::{fd_cng_encode_sid, generate_comfort_noise_enc};
use crate::evs::enc::plc_enc_ext::g_plc_enc_info;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::l_sub;
use crate::CodecError;

/// The inputs of `enc_acelp_tcx_main` that are not the state.
pub struct AcelpTcxMainInput<'a> {
    /// `new_samples`: the new samples at the core rate (`old_inp_16k + L_INP_MEM`).
    pub new_samples: &'a [i16],
    pub coder_type: i16,
    /// `pitch`: open-loop pitch values for quantization.
    pub pitch: &'a [i16],
    /// `voicing`: open-loop pitch gains.
    pub voicing: &'a [i16],
    /// `Aw`: weighted `A(z)` unquantized for the subframes.
    pub aw: &'a mut [i16],
    pub lsp_new: &'a [i16],
    pub lsp_mid: &'a [i16],
    /// `bwe_exc_extended`: the bandwidth extended excitation (output).
    pub bwe_exc_extended: &'a mut [i32],
    /// `voice_factors`: the voicing factors (output).
    pub voice_factors: &'a mut [i16],
    /// `pitch_buf`: the floating pitch of each subframe (output).
    pub pitch_buf: &'a mut [i16],
    pub vad_hover_flag: i16,
    pub vad_flag_dtx: i16,
    pub q_new: i16,
    pub shift: i16,
}

/// Length of the reference's local `old_bwe_exc`: `(PIT16k_MAX + (L_FRAME16k + 1) + L_SUBFR16k) * 2`.
const OLD_BWE_EXC_LENGTH: usize =
    (PIT16K_MAX as usize + (L_FRAME16K as usize + 1) + L_SUBFR16K as usize) * 2;

/// `enc_acelp_tcx_main`: encode the frame with the LPD core.
///
/// # Errors
/// Whatever the core coders return.
pub fn enc_acelp_tcx_main(
    st: &mut EncoderState,
    input: &mut AcelpTcxMainInput<'_>,
) -> Result<(), CodecError> {
    // excitation buffer, `ptr_bwe_exc` points `PIT16k_MAX * 2` into it
    let mut old_bwe_exc = [0i16; OLD_BWE_EXC_LENGTH];
    let bwe_exc_at = PIT16K_MAX as usize * 2;
    if st.last_core == ACELP_CORE {
        old_bwe_exc[..bwe_exc_at].copy_from_slice(&st.old_bwe_exc[..bwe_exc_at]);
    }

    // PLC: [Guided ACELP PLC]
    let (total_brate, bwidth, clas) = (st.total_brate, st.bwidth, st.clas);
    g_plc_enc_info(&mut st.plc_ext, total_brate, bwidth, clas, input.coder_type);

    if l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) == 0
        || l_sub(st.core_brate, i32::from(SID_2K40)) == 0
    {
        return enc_acelp_tcx_main_comfort_noise(st, input);
    }

    // Run Core Coder
    if st.tcxonly == 0 {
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
            &mut OpenLoopBuffers {
                pitch_buf: input.pitch_buf,
                voice_factors: input.voice_factors,
                bwe_exc: &mut old_bwe_exc,
                bwe_exc_at,
            },
        )?;
    } else {
        let (mut q_new, mut shift) = (input.q_new, input.shift);
        core_encode_twodiv(
            input.new_samples,
            st,
            input.coder_type,
            input.pitch,
            input.voicing,
            input.aw,
            &mut q_new,
            &mut shift,
        )?;
        // the scalings are returned through the reference's pointers
        input.q_new = q_new;
        input.shift = shift;
    }

    // Apply non linearity to the SHB excitation
    if st.core == ACELP_CORE && st.igf != 0 {
        non_linearity(
            &old_bwe_exc[bwe_exc_at..],
            input.bwe_exc_extended,
            L_FRAME32K,
            &mut st.bwe_non_lin_prev_scale,
            input.q_new,
            input.coder_type,
            input.voice_factors,
            st.l_frame,
        );

        // update the old BWE exe memory
        st.old_bwe_exc[..bwe_exc_at]
            .copy_from_slice(&old_bwe_exc[L_FRAME32K as usize..L_FRAME32K as usize + bwe_exc_at]);
    } else {
        st.old_bwe_exc_extended[..NL_BUFF_OFFSET as usize].fill(0);
        st.old_bwe_exc[..bwe_exc_at].fill(0);
        st.bwe_non_lin_prev_scale = 0;
    }

    // coreSwitching update of MODE1 parameters in the last frame
    st.last_coder_type = input.coder_type;
    Ok(())
}

/// The comfort noise frames of `enc_acelp_tcx_main`: the SID coder, the comfort noise generation
/// and the update of the core encoder.
fn enc_acelp_tcx_main_comfort_noise(
    st: &mut EncoderState,
    input: &mut AcelpTcxMainInput<'_>,
) -> Result<(), CodecError> {
    // Run SID Coder
    if st.core_brate == i32::from(SID_2K40) {
        let preemph_fac = st.preemph_fac;
        fd_cng_encode_sid(st, preemph_fac);
    }

    // Generate Comfort Noise
    generate_comfort_noise_enc(st, input.q_new, 1);

    // Update Core Encoder
    let (time_domain_buffer, a_cng) = match st
        .h_fd_cng_enc
        .as_ref()
        .and_then(|enc| enc.h_fd_cng_com.as_ref())
    {
        Some(com) => (com.time_domain_buffer, com.a_cng),
        None => return Err(CodecError::Malformed("no FD-CNG instance")),
    };
    core_encode_update_cng(
        st,
        &time_domain_buffer,
        &a_cng,
        input.aw,
        input.q_new,
        input.shift,
    );

    // coreSwitching update of MODE1 parameters in the last frame
    st.last_coder_type = input.coder_type;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::TCX_20_CORE;

    struct Buffers {
        aw: [i16; 85],
        bwe_exc_extended: [i32; 16],
        voice_factors: [i16; 4],
        pitch_buf: [i16; 4],
    }

    fn buffers() -> Buffers {
        Buffers {
            aw: [0; 85],
            bwe_exc_extended: [0; 16],
            voice_factors: [0; 4],
            pitch_buf: [0; 4],
        }
    }

    fn input(coder_type: i16, buffers: &mut Buffers) -> AcelpTcxMainInput<'_> {
        AcelpTcxMainInput {
            new_samples: &[0; 8],
            coder_type,
            pitch: &[0; 3],
            voicing: &[0; 3],
            aw: &mut buffers.aw,
            lsp_new: &[0; 16],
            lsp_mid: &[0; 16],
            bwe_exc_extended: &mut buffers.bwe_exc_extended,
            voice_factors: &mut buffers.voice_factors,
            pitch_buf: &mut buffers.pitch_buf,
            vad_hover_flag: 0,
            vad_flag_dtx: 0,
            q_new: 0,
            shift: 0,
        }
    }

    #[test]
    fn a_comfort_noise_frame_without_the_fd_cng_instance_is_malformed() {
        // the reference dereferences `hFdCngEnc`: without it the frame is an error, and the coder
        // type of the last frame is not updated
        let mut st = Box::new(EncoderState::zeroed());
        st.core_brate = i32::from(FRAME_NO_DATA);
        st.last_coder_type = 3;
        let mut frame = buffers();
        assert!(matches!(
            enc_acelp_tcx_main(&mut st, &mut input(1, &mut frame)),
            Err(CodecError::Malformed(_))
        ));
        assert_eq!(st.last_coder_type, 3);
    }

    #[test]
    fn an_error_of_the_core_coder_leaves_the_coder_type_of_the_last_frame() {
        let mut st = Box::new(EncoderState::zeroed());
        st.core_brate = 13200;
        st.core = TCX_20_CORE;
        // `core_encode_twodiv` asserts `tcxMode` is TCX-20 or TCX-10, before it changes any state
        st.tcxonly = 1;
        st.tcx_mode = 0;
        st.old_bwe_exc_extended[0] = 7;
        let mut frame = buffers();
        assert!(enc_acelp_tcx_main(&mut st, &mut input(2, &mut frame)).is_err());
        assert_eq!(st.last_coder_type, 0);
        assert_eq!(st.old_bwe_exc_extended[0], 7);
    }
}
