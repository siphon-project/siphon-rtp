//! TS 26.442 `lib_enc/enc_gen_voic_fx.c`: encoding of generic (GC) and voiced (VC) frames
//! (TS 26.445 §5.2.3.1): the ACELP subframe loop with the adaptive codebook, the algebraic
//! codebook and the gain quantiser.
//!
//! Above 24.4 kbit/s the transform-domain contribution (`transf_cdbk_enc_fx`) is coded, with the
//! harmonicity flag of the 24.4 to 32 kbit/s rates, and above 32 kbit/s the gains are quantised
//! by `gain_enc_SQ_fx`.

use crate::evs::cnst::{
    ACELP_24K40, ACELP_32K, ACELP_8K00, GENERIC, INACTIVE, IND_HARM_FLAG_ACELP, IND_LP_FILT_SELECT,
    IND_UNUSED, L_FRAME, L_INTERPOL2, L_SUBFR, M, MODE1, NB_SUBFR, NORMAL_OPERATION, PIT16K_MAX,
    PIT16K_MIN, PIT_MAX, PIT_MIN, PIT_UP_SAMP, Q_AVQ_OUT_DEC,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::est_tilt::est_tilt2;
use crate::evs::com::pred_lt4::pred_lt4;
use crate::evs::com::swb_tbe_com::{prep_tbe_exc, tbe_celp_exc};
use crate::evs::com::syn_filt::syn_filt_s;
use crate::evs::com::tools::{copy, copy_scale_sig, scale_sig};
use crate::evs::enc::enc_higher_acelp::transf_cdbk_enc_with_state_memories;
use crate::evs::enc::find_tar::find_targets;
use crate::evs::enc::gain_enc::{gain_enc_lbr, gain_enc_mless, gain_enc_sq};
use crate::evs::enc::gp_clip::{gp_clip, gp_clip_test_gain_pit};
use crate::evs::enc::inov_enc::inov_encode;
use crate::evs::enc::lp_exc_e::lp_filt_exc_enc;
use crate::evs::enc::pit_enc::pit_encode;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::PITCH_INTER4_2;
use crate::itu::basic_ops::{add, l_add, l_mac, l_msu, l_mult, l_negate, l_shl, round_word, sub};
use crate::CodecError;

/// `encod_gen_voic_fx`: encode a generic, voiced or inactive (AVQ) frame of `l_frame` samples.
///
/// `speech` (`speech_at` the index of the reference's `speech_fx[0]`, the history before it being
/// read), `aw`, `aq`, `t_op`, `voicing`, `res` are the frame's inputs; `syn`, `exc`
/// (`exc_at` the index of `exc_fx[0]`, the history before it being read), `pitch_buf`,
/// `voice_factors` and `bwe_exc` (`bwe_exc_at` likewise) the outputs.
/// `exc` also holds the one sample after the frame (the reference's `L_EXC` buffer is one longer), which the last subframe's `pred_lt4` writes and the LP filter reads. The reference's `mem`
/// argument is always the encoder's own `LPDmem`, used through `st`. `exc2` is the enhanced
/// excitation (written above 24.4 kbit/s), `unbits` the unused bits `transf_cdbk_enc_fx` carries
/// from one subframe to the next.
///
/// # Errors
/// None at present; the `Result` is kept for the callers' signature.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn encod_gen_voic(
    st: &mut EncoderState,
    l_frame: i16,
    sharp_flag: i16,
    speech: &[i16],
    speech_at: usize,
    aw: &[i16],
    aq: &[i16],
    coder_type: i16,
    es_pred: i16,
    t_op: &[i16],
    voicing: &[i16],
    res: &[i16],
    syn: &mut [i16],
    exc: &mut [i16],
    exc_at: usize,
    exc2: &mut [i16],
    pitch_buf: &mut [i16],
    voice_factors: &mut [i16],
    bwe_exc: &mut [i16],
    bwe_exc_at: usize,
    unbits: &mut i16,
    shift: i16,
    q_new: i16,
) -> Result<(), CodecError> {
    let mut xn = [0i16; L_SUBFR as usize];
    let mut xn2 = [0i16; L_SUBFR as usize];
    let mut cn = [0i16; L_SUBFR as usize];
    let mut h1 = [0i16; L_SUBFR as usize + M as usize + 1];
    let mut h2 = [0i16; L_SUBFR as usize + M as usize + 1];
    let mut code = [0i16; L_SUBFR as usize];
    let mut y1 = [0i16; L_SUBFR as usize];
    let mut y2 = [0i16; L_SUBFR as usize];
    let mut gain_pit: i16 = 0;
    let mut voice_fac: i16 = 0;
    let mut gain_code: i32 = 0;
    let mut gain_inov: i16 = 0;
    let mut gc_mem = [0i32; NB_SUBFR as usize - 1];
    let mut gp_mem = [0i16; NB_SUBFR as usize - 1];
    let (mut t0, mut t0_frac): (i16, i16) = (0, 0);
    let mut g_corr = [0i16; 10];
    let mut error: i16 = 0;
    let mut unbits_pi: i16 = 0;
    let mut norm_gain_code: i32 = 0;
    let mut pitch_limit_flag: i16 = 0;
    let mut lp_flag: i16 = 0;
    let mut gain_pre_q: i16 = 0;
    let mut code_pre_q = [0i16; L_SUBFR as usize];

    let (mut t0_max, mut t0_min) = if sub(l_frame, L_FRAME) == 0 {
        (PIT_MAX, PIT_MIN)
    } else {
        // L_frame == L_FRAME16k
        (PIT16K_MAX, PIT16K_MIN)
    };

    let shift_wsp = add(q_new, shift);

    let mut p_aw = 0usize;
    let mut p_aq = 0usize;
    let mut pt_pitch = 0usize;

    // set and write harmonicity flag
    let mut harm_flag_acelp: i16 = 0;
    if st.core_brate > i32::from(ACELP_24K40)
        && st.core_brate <= i32::from(ACELP_32K)
        && sub(coder_type, GENERIC) == 0
    {
        if sub(st.last_harm_flag_acelp, 2) > 0 {
            harm_flag_acelp = 1;
        }
        push_indice(st, IND_HARM_FLAG_ACELP, harm_flag_acelp as u16, 1);
    }

    // ACELP subframe loop
    let mut i_subfr: i16 = 0;
    while i_subfr < l_frame {
        let subframe = i_subfr as usize;
        let at = exc_at + subframe;
        let core_brate = st.core_brate;

        // Find the excitation search target "xn" and innovation target in residual domain "cn",
        // compute the impulse response, h1[], of the weighted synthesis filter
        copy(&res[subframe..], &mut exc[at..], L_SUBFR);
        let preemph_fac = st.preemph_fac;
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
            preemph_fac,
            &mut xn,
            Some(&mut cn),
            &mut h1,
        );
        copy_scale_sig(&h1, &mut h2, L_SUBFR, -2);
        scale_sig(&mut h1, L_SUBFR, add(1, shift)); // set h1[] in Q14 with scaling for convolution
        scale_sig(&mut xn, L_SUBFR, shift); // scaling of xn[] to limit dynamic at 12 bits

        pitch_buf[pt_pitch] = pit_encode(
            st,
            core_brate,
            0,
            l_frame,
            coder_type,
            &mut pitch_limit_flag,
            i_subfr,
            exc,
            exc_at,
            L_SUBFR,
            t_op,
            &mut t0_min,
            &mut t0_max,
            &mut t0,
            &mut t0_frac,
            &h1,
            &xn,
        );

        tbe_celp_exc(
            l_frame, i_subfr, t0, t0_frac, &mut error, bwe_exc, bwe_exc_at,
        );

        // Find adaptive exitation
        pred_lt4(
            exc,
            at,
            t0,
            t0_frac,
            L_SUBFR + 1,
            &PITCH_INTER4_2,
            L_INTERPOL2,
            PIT_UP_SAMP,
        );

        // Gain clipping test to avoid unstable synthesis on frame erasure
        let mut clip_gain = gp_clip(
            core_brate,
            voicing,
            i_subfr,
            coder_type,
            &xn,
            &mut st.clip_var,
            sub(shift_wsp, 1),
        );
        if sub(coder_type, INACTIVE) == 0 {
            // in case of AVQ inactive, limit the gain to 0.65
            clip_gain = 2;
        }

        // LP filtering of the adaptive excitation, codebook target computation
        let lp_select = lp_filt_exc_enc(
            MODE1,
            core_brate,
            0,
            coder_type,
            i_subfr,
            exc,
            exc_at,
            &h1,
            &xn,
            &mut y1,
            &mut xn2,
            L_SUBFR,
            l_frame,
            &mut g_corr,
            clip_gain,
            &mut gain_pit,
            &mut lp_flag,
        );
        if sub(lp_flag, NORMAL_OPERATION) == 0 {
            push_indice(st, IND_LP_FILT_SELECT, lp_select as u16, 1);
        }

        // lowrate_pitchGain = 0.9 * lowrate_pitchGain + 0.1 * gain_pit (Q14*Q16(0.1) + Q15 -> Q15)
        st.lowrate_pitch_gain =
            round_word(l_mac(l_mult(29491, st.lowrate_pitch_gain), 6554, gain_pit));

        // Transform domain contribution encoding - active frames
        if core_brate > i32::from(ACELP_24K40) && sub(coder_type, INACTIVE) != 0 {
            let extl = st.extl;
            transf_cdbk_enc_with_state_memories(
                st,
                core_brate,
                extl,
                coder_type,
                harm_flag_acelp,
                i_subfr,
                -1,
                &mut cn,
                exc,
                exc_at,
                &aq[p_aq..],
                &aw[p_aw..],
                &h1,
                &mut xn,
                &mut xn2,
                &y1,
                &y2,
                es_pred,
                &mut gain_pit,
                gain_code,
                &mut g_corr,
                clip_gain,
                &mut gain_pre_q,
                &mut code_pre_q,
                unbits,
                q_new,
                shift,
            );
        }

        // Innovation encoding
        let last_l_frame = st.last_l_frame;
        let bwidth = st.bwidth;
        let tilt_code = st.lp_dmem.tilt_code;
        inov_encode(
            st,
            core_brate,
            0,
            l_frame,
            last_l_frame,
            coder_type,
            bwidth,
            sharp_flag,
            i_subfr,
            -1,
            &aq[p_aq..],
            gain_pit,
            &mut cn,
            &exc[exc_at..],
            &mut h2,
            tilt_code,
            pitch_buf[pt_pitch],
            &xn2,
            &mut code,
            &mut y2,
            &mut unbits_pi,
            shift,
        );

        // Gain encoding
        if core_brate <= i32::from(ACELP_8K00) {
            gain_enc_lbr(
                st,
                core_brate,
                coder_type,
                i_subfr,
                &xn,
                &y1,
                shift_wsp,
                &y2,
                &code,
                &mut gain_pit,
                &mut gain_code,
                &mut gain_inov,
                &mut norm_gain_code,
                &g_corr,
                &mut gc_mem,
                &mut gp_mem,
                clip_gain,
            );
        } else if core_brate > i32::from(ACELP_32K) {
            gain_enc_sq(
                st,
                core_brate,
                coder_type,
                i_subfr,
                -1,
                &xn,
                &y1,
                &y2,
                &code,
                es_pred,
                &mut gain_pit,
                &mut gain_code,
                &mut gain_inov,
                &mut norm_gain_code,
                &g_corr,
                clip_gain,
                shift_wsp,
            );
        } else {
            gain_enc_mless(
                st,
                core_brate,
                l_frame,
                coder_type,
                i_subfr,
                -1,
                &xn,
                &y1,
                shift_wsp,
                &y2,
                &code,
                es_pred,
                &mut gain_pit,
                &mut gain_code,
                &mut gain_inov,
                &mut norm_gain_code,
                &g_corr,
                clip_gain,
            );
        }

        if sub(st.last_ppp_mode, 1) == 0 {
            // SC-VBR - all other st->clip_var values will be updated even in a PPP frame
            st.clip_var[1] = gain_pit;
        }
        gp_clip_test_gain_pit(core_brate, gain_pit, &mut st.clip_var);

        let l_gcode = l_shl(gain_code, q_new); // scaled gain_code with Qnew -> Q16
        let gcode16 = round_word(l_gcode);
        st.lp_dmem.tilt_code =
            est_tilt2(&exc[at..], gain_pit, &code, l_gcode, &mut voice_fac, shift);

        // Transform domain contribution encoding - inactive frames
        if core_brate > i32::from(ACELP_24K40) && sub(coder_type, INACTIVE) == 0 {
            let extl = st.extl;
            transf_cdbk_enc_with_state_memories(
                st,
                core_brate,
                extl,
                coder_type,
                0,
                i_subfr,
                -1,
                &mut cn,
                exc,
                exc_at,
                &aq[p_aq..],
                &aw[p_aw..],
                &h1,
                &mut xn,
                &mut xn2,
                &y1,
                &y2,
                es_pred,
                &mut gain_pit,
                gain_code,
                &mut g_corr,
                clip_gain,
                &mut gain_pre_q,
                &mut code_pre_q,
                unbits,
                q_new,
                shift,
            );
        }

        // Update memory of the weighting filter:
        // mem_w0 = xn[L_SUBFR-1] - (gain_pit*y1[L_SUBFR-1]) - (gain_code*y2[L_SUBFR-1])
        let last = L_SUBFR as usize - 1;
        let mut l_tmp = l_mult(gcode16, y2[last]);
        l_tmp = l_shl(l_tmp, add(5, shift));
        l_tmp = l_negate(l_tmp);
        l_tmp = l_mac(l_tmp, xn[last], 16384);
        l_tmp = l_msu(l_tmp, y1[last], gain_pit);
        l_tmp = l_shl(l_tmp, sub(1, shift));
        st.lp_dmem.mem_w0 = round_word(l_tmp); // Q_new-1

        if core_brate > i32::from(ACELP_24K40) {
            let tmp1 = add(16 - (2 + Q_AVQ_OUT_DEC + 1), q_new);
            for i in 0..L_SUBFR as usize {
                // Contribution from AVQ layer
                let mut l_tmp1 = l_mult(gain_pre_q, code_pre_q[i]); // Q2 + Q6 -> Q9
                l_tmp1 = l_shl(l_tmp1, tmp1); // Q16 + Q_exc

                // Compute exc2
                let l_tmp = l_shl(l_mult(gain_pit, exc[at + i]), 1);
                exc2[subframe + i] = round_word(l_add(l_tmp, l_tmp1));

                // code in Q9, gain_pit in Q14
                let mut l_tmp = l_mult(gcode16, code[i]);
                l_tmp = l_shl(l_tmp, 5);
                l_tmp = l_mac(l_tmp, exc[at + i], gain_pit);
                l_tmp = l_shl(l_tmp, 1); // saturation can occur here
                exc[at + i] = round_word(l_add(l_tmp, l_tmp1));
            }
        } else {
            // Construct adaptive part of the excitation; the non-enhanced excitation is saved for
            // FEC_exc. code in Q9, gain_pit in Q14
            for i in 0..L_SUBFR as usize {
                let mut l_tmp = l_mult(gcode16, code[i]);
                l_tmp = l_shl(l_tmp, 5);
                l_tmp = l_mac(l_tmp, exc[at + i], gain_pit);
                l_tmp = l_shl(l_tmp, 1); // saturation can occur here
                exc[at + i] = round_word(l_tmp);
            }
        }

        // Prepare TBE excitation
        prep_tbe_exc(
            l_frame,
            i_subfr,
            gain_pit,
            gain_code,
            &code,
            voice_fac,
            &mut voice_factors[subframe / L_SUBFR as usize],
            &mut bwe_exc[bwe_exc_at..],
            gain_pre_q,
            &code_pre_q,
            q_new,
            t0,
            t0_frac,
            coder_type,
            core_brate,
        );

        // Synthesize speech to update mem_syn[]. Update A(z) filters
        syn_filt_s(
            1,
            &aq[p_aq..],
            M,
            &exc[at..],
            &mut syn[subframe..],
            L_SUBFR,
            &mut st.lp_dmem.mem_syn,
            1,
        );
        p_aw += M as usize + 1;
        p_aq += M as usize + 1;
        pt_pitch += 1;
        i_subfr += L_SUBFR;
    }

    // write reserved bits
    while unbits_pi > 0 {
        let i = unbits_pi.min(16);
        push_indice(st, IND_UNUSED, 0, i);
        unbits_pi -= i;
    }

    // SC-VBR
    st.prev_ppp_gain_pit = gain_pit;
    st.prev_tilt_code = st.lp_dmem.tilt_code;
    Ok(())
}
