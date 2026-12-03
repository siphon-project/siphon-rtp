//! TS 26.442 `lib_enc/enc_ppp_fx.c`: the SC-VBR quarter-rate PPP frames (TS 26.445 §5.2.3.4):
//! the excitation of the frame is the waveform interpolation of its pitch period prototype
//! ([`ppp_voiced_encoder`]), and the synthesis memories are run over it. A frame the prototype
//! coder cannot code (`bump_up`) is left to the caller to code with CELP, after the signalling is
//! written again for the voiced / generic coder.

use crate::evs::cnst::{
    ACELP_7K20, GENERIC, L_FRAME, L_SUBFR, M, NB_SUBFR, NB_SUBFR16K, TILT_FAC_FX, VOICED,
};
use crate::evs::com::bitstream::reset_indices_enc;
use crate::evs::com::lsf_tools::e_lpc_f_lsp_a_conversion;
use crate::evs::com::ppp::deemph_lpc;
use crate::evs::com::swb_tbe_com::interp_code_5over2;
use crate::evs::com::syn_filt::syn_filt_s;
use crate::evs::com::tools::{copy, scale_sig, set16};
use crate::evs::enc::decision_matrix_enc::signalling_enc;
use crate::evs::enc::find_tar::find_targets;
use crate::evs::enc::gp_clip::{gp_clip, gp_clip_test_gain_pit};
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::voiced_enc::ppp_voiced_encoder;
use crate::itu::basic_ops::{add, shr, sub};
use crate::CodecError;

/// `encod_ppp_fx`: encode a SC-VBR frame with PPP. `speech` / `speech_at` is the input speech with
/// its history, `aw` / `aq` the weighted unquantised and the quantised `A(z)` of the subframes,
/// `res` the residual, `t_op` the open-loop pitch (`t_op[1]` is the lag of the prototype) and
/// `voicing` its gains. `exc` (from `exc_at`) gets the excitation, `exc2` its copy, `synth` the
/// core synthesis, `pitch_buf` the pitch of the subframes, `bwe_exc` (from `bwe_exc_at`) the
/// excitation for the SWB TBE and `voice_factors` is cleared. On a bump-up (`st.bump_up`) the
/// frame is not coded: `st.ppp_mode` is cleared, the rate set to 7.2 kbit/s, `*coder_type` set to
/// generic or voiced and the indices written again with its signalling; nothing else is output.
///
/// # Errors
/// What [`signalling_enc`] returns.
#[allow(clippy::too_many_arguments)]
pub fn encod_ppp(
    st: &mut EncoderState,
    speech: &[i16],
    speech_at: usize,
    aw: &[i16],
    aq: &[i16],
    coder_type: &mut i16,
    sharp_flag: i16,
    t_op: &[i16],
    voicing: &[i16],
    res: &[i16],
    synth: &mut [i16],
    exc: &mut [i16],
    exc_at: usize,
    exc2: &mut [i16],
    pitch_buf: &mut [i16],
    voice_factors: &mut [i16],
    bwe_exc: &mut [i16],
    bwe_exc_at: usize,
    q_new: i16,
    shift: i16,
) -> Result<(), CodecError> {
    let mut xn = [0_i16; L_SUBFR as usize]; // Target vector for pitch search
    let mut h1 = [0_i16; L_SUBFR as usize + M as usize + 1]; // Impulse response vector
    let mut p_aq_old = [0_i16; M as usize + 1];
    let mut exc_q_ppp = [0_i16; L_FRAME as usize];
    let mut p_aq_curr = [0_i16; M as usize];
    let mut pitch = [0_i16; NB_SUBFR as usize];
    let mut lpc_de_old = [0_i16; M as usize + 1];
    let mut lpc_de_curr = [0_i16; M as usize + 1];
    let shift_wsp = add(q_new, shift);
    let saved_q_new = q_new;

    let rate_ctrl = st.rate_control;

    // ACELP subframe loop
    let mut p_aw = 0_usize;
    let mut p_aq = 0_usize;
    let mut i_subfr: i16 = 0;
    while i_subfr < L_FRAME {
        let subframe = i_subfr as usize;

        // Bandwidth expansion of A(z) filter coefficients
        // Find the the excitation search target "xn" and innovation
        // target in residual domain "cn"
        // Compute impulse response, h1[], of weighted synthesis filter
        copy(&res[subframe..], &mut exc[exc_at + subframe..], L_SUBFR);

        find_targets(
            speech,
            speech_at,
            &st.lp_dmem.mem_syn,
            i_subfr,
            &mut st.lp_dmem.mem_w0,
            &aq[p_aq..],
            res,
            L_SUBFR,
            &aw[p_aw..],
            TILT_FAC_FX,
            &mut xn,
            None,
            &mut h1,
        );

        // scale xn[] and h1[] to avoid overflow in dot_product12()
        scale_sig(&mut xn, L_SUBFR, shift); // scaling of xn[] to limit dynamic at 12 bits

        // call voiced encoder at this point
        if i_subfr == 0 {
            // generate the L_FRAME exc
            for k in 0..M as usize {
                p_aq_curr[k] = aq[p_aq + k + 3 * (M as usize + 1) + 1];
            }

            e_lpc_f_lsp_a_conversion(&st.lsp_old, &mut p_aq_old, M);
            deemph_lpc(&p_aq_curr, &p_aq_old, &mut lpc_de_curr, &mut lpc_de_old, 1);
            // both outputs LPC_de_curr_fx and LPC_de_old_fx are in Q12

            // last frame-end lpc and curr frame-end lpc
            let vadsnr = st.vadsnr;
            ppp_voiced_encoder(
                st,
                res,
                &mut exc_q_ppp,
                t_op[1],
                &lpc_de_old,
                &lpc_de_curr,
                exc,
                exc_at,
                &mut pitch,
                vadsnr,
                q_new,
            );

            // (the reference's `Q_new` is by value: no change of Q)
            scale_sig(&mut exc[exc_at..], L_FRAME, sub(saved_q_new, q_new));
            if sub(st.bump_up, 1) == 0 {
                i_subfr = L_FRAME;
            }
        }

        if sub(st.bump_up, 1) != 0 {
            // Gain clipping test to avoid unstable synthesis on frame erasure
            // or in case of floating point encoder & fixed p. decoder
            let core_brate = st.core_brate;
            let _ = gp_clip(
                core_brate,
                voicing,
                i_subfr,
                *coder_type,
                &xn,
                &mut st.clip_var,
                sub(shift_wsp, 1),
            );

            // run the above to maintain gain clipping memories
            gp_clip_test_gain_pit(core_brate, st.prev_ppp_gain_pit, &mut st.clip_var);

            // Synthesize speech to update mem_syn[]. Update A(z) filters
            syn_filt_s(
                1,
                &aq[p_aq..],
                M,
                &exc_q_ppp[subframe..],
                &mut synth[subframe..],
                L_SUBFR,
                &mut st.lp_dmem.mem_syn,
                1,
            );

            p_aw += M as usize + 1;
            p_aq += M as usize + 1;
        }
        i_subfr += L_SUBFR;
    } // end of subframe loop

    if st.bump_up != 0 {
        // PPP failed, bump up
        st.ppp_mode = 0;
        st.core_brate = i32::from(ACELP_7K20);
        st.pppcount_e = 0;

        if st.set_ppp_generic != 0 {
            *coder_type = GENERIC;
        } else {
            *coder_type = VOICED;
        }

        // We write signalling indices again only in case of bump_up
        // delete previous indices
        reset_indices_enc(st);

        // signalling matrix (writing of signalling bits)
        signalling_enc(st, *coder_type, sharp_flag)?;
    } else {
        copy(&exc_q_ppp, &mut exc[exc_at..], L_FRAME);

        // Updates: last value of new target is stored in mem_w0
        st.lp_dmem.mem_w0 = sub(
            shr(xn[L_SUBFR as usize - 1], shift),
            shr(exc[exc_at + L_FRAME as usize - 1], 1),
        ); // Q_new-1

        copy(&exc[exc_at..], exc2, L_FRAME);

        st.dm.prev_state = 2; // Q0 dispMem index 0
        st.dm.prev_gain_pit[0] = st.prev_ppp_gain_pit; // Q14 dispMem index 2

        for k in 1..5 {
            st.dm.prev_gain_pit[k] = st.dm.prev_gain_pit[k - 1];
        }

        st.lp_dmem.tilt_code = st.prev_tilt_code;
        copy(&pitch, pitch_buf, NB_SUBFR);
        pitch_buf[NB_SUBFR16K as usize - 1] = pitch[NB_SUBFR as usize - 1];

        interp_code_5over2(exc2, &mut bwe_exc[bwe_exc_at..], L_FRAME);
        set16(voice_factors, 0, NB_SUBFR16K);
    }

    st.rate_control = rate_ctrl;
    Ok(())
}
