//! TS 26.442 `lib_enc/enc_tran_fx.c`: encoding of transition (TC) frames (TS 26.445 §5.2.3.1.3):
//! the subframe loop around [`transition_enc`], the innovation search and the gain quantisation,
//! and the signalling of the subframe that holds the first glottal impulse.
//!
//! Above 24.4 kbit/s the transform-domain contribution (`transf_cdbk_enc_fx`) is coded and, above
//! 32 kbit/s, the joint-optimisation gains are quantised by `gain_enc_SQ_fx`.

use crate::evs::cnst::{
    ACELP_24K40, ACELP_32K, IND_TC_SUBFR, IND_UNUSED, L_FRAME, L_FRAME16K, L_SUBFR, M,
    Q_AVQ_OUT_DEC, TC_0_0, TC_0_128, TC_0_192, TC_0_64,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::est_tilt::est_tilt2;
use crate::evs::com::swb_tbe_com::prep_tbe_exc;
use crate::evs::com::syn_filt::syn_filt_s;
use crate::evs::com::tools::{copy, copy_scale_sig, scale_sig};
use crate::evs::enc::enc_higher_acelp::transf_cdbk_enc_with_state_memories;
use crate::evs::enc::find_tar::find_targets;
use crate::evs::enc::gain_enc::{gain_enc_mless, gain_enc_sq, gain_enc_tc};
use crate::evs::enc::gp_clip::gp_clip_test_gain_pit;
use crate::evs::enc::inov_enc::inov_encode;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::transition_enc::transition_enc;
use crate::itu::basic_ops::{
    add, l_mac, l_msu, l_mult, l_negate, l_shl, mult_r, norm_s, round_word, shl, sub,
};
use crate::CodecError;

/// `encod_tran_fx`: encode a transition frame of `l_frame` samples. Returns `tc_subfr`, the
/// transition-coding subframe indication (which subframe holds the first glottal impulse).
///
/// `speech` (`speech_at` the index of the reference's `speech_fx[0]`, the history before it being
/// read), `aw`, `aq`, `t_op`, `voicing`, `res` are the frame's inputs; `syn`, `exc` / `exc2`
/// (`exc_at` the index of `exc_fx[0]`, the history before it being read), `pitch_buf`,
/// `voice_factors` and `bwe_exc` (`bwe_exc_at` likewise) the outputs.
/// `exc` also holds the one sample after the frame (the reference's `L_EXC` buffer is one longer), which the last subframe's `pred_lt4` writes and the LP filter reads. `gsc_attack_flag` marks an
/// audio attack coded in the transition mode. The reference's `mem` argument is always the
/// encoder's own `LPDmem`, used through `st`. `unbits` is the number of unused bits that
/// `transf_cdbk_enc_fx` carries from one subframe to the next.
///
/// # Errors
/// None at present; the `Result` is kept for the callers' signature.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn encod_tran(
    st: &mut EncoderState,
    l_frame: i16,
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
    gsc_attack_flag: i16,
    sharp_flag: i16,
    unbits: &mut i16,
    shift: i16,
    q_new: i16,
) -> Result<i16, CodecError> {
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
    let (mut position, mut clip_gain): (i16, i16) = (0, 0);
    let (mut t0, mut t0_frac): (i16, i16) = (0, 0);
    let mut g_corr = [0i16; 10];
    let mut unbits_pi: i16 = 0;
    let mut norm_gain_code: i32 = 0;
    let mut gain_pre_q: i16 = 0;
    let mut code_pre_q = [0i16; L_SUBFR as usize];

    let (mut t0_max, mut t0_min) = if sub(l_frame, L_FRAME) == 0 {
        (crate::evs::cnst::PIT_MAX, crate::evs::cnst::PIT_MIN)
    } else {
        // L_frame == L_FRAME16k
        (crate::evs::cnst::PIT16K_MAX, crate::evs::cnst::PIT16K_MIN)
    };

    let mut jopt_flag: i16 = 0;
    let mut tc_subfr: i16 = -1;
    if gsc_attack_flag != 0 {
        tc_subfr = 3 * L_SUBFR;
    }

    let shift_wsp = add(q_new, shift);
    let mut p_aw = 0usize;
    let mut p_aq = 0usize;
    let mut pt_pitch = 0usize;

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
        scale_sig(&mut xn, L_SUBFR, shift);

        // TC: subframe determination & adaptive/glottal part of excitation construction
        transition_enc(
            st,
            core_brate,
            l_frame,
            coder_type,
            i_subfr,
            &mut tc_subfr,
            &mut jopt_flag,
            &mut position,
            voicing,
            t_op,
            &mut t0,
            &mut t0_frac,
            &mut t0_min,
            &mut t0_max,
            exc,
            exc_at,
            &mut y1,
            res,
            &h1,
            &xn,
            &mut xn2,
            &mut gain_pit,
            &mut g_corr,
            &mut clip_gain,
            pitch_buf,
            &mut pt_pitch,
            bwe_exc,
            bwe_exc_at,
            q_new,
            shift,
        );

        // Transform domain contribution encoding - active frames
        if core_brate > i32::from(ACELP_24K40) {
            let extl = st.extl;
            transf_cdbk_enc_with_state_memories(
                st,
                core_brate,
                extl,
                coder_type,
                0,
                i_subfr,
                tc_subfr,
                &mut cn,
                exc,
                exc_at,
                &aq[p_aq..],
                // the reference passes the frame's `Aw_fx`, not the subframe's `p_Aw`
                aw,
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

        // ACELP codebook search + pitch sharpening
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
            tc_subfr,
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
        if sub(st.l_frame, L_FRAME16K) == 0
            && tc_subfr == 0
            && sub(i_subfr, L_SUBFR) == 0
            && sub(t0, 2 * L_SUBFR) == 0
        {
            jopt_flag = 1;
        }

        // Quantize the gains. Test quantized gain of pitch for pitch clipping algorithm.
        // Update tilt of code: 0.0 (unvoiced) to 0.5 (voiced)
        if jopt_flag == 0 {
            gain_enc_tc(
                st,
                core_brate,
                l_frame,
                i_subfr,
                tc_subfr,
                &xn,
                &y2,
                &code,
                es_pred,
                &mut gain_pit,
                &mut gain_code,
                &mut gain_inov,
                &mut norm_gain_code,
                shift_wsp,
            );
        } else if core_brate > i32::from(ACELP_32K) {
            // SQ gain_pit and gain_code
            gain_enc_sq(
                st,
                core_brate,
                coder_type,
                i_subfr,
                tc_subfr,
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
            // VQ gain_pit and gain_code
            gain_enc_mless(
                st,
                core_brate,
                l_frame,
                coder_type,
                i_subfr,
                tc_subfr,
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
        gp_clip_test_gain_pit(core_brate, gain_pit, &mut st.clip_var);

        let l_gcode = l_shl(gain_code, q_new); // scaled gain_code with Qnew -> Q16
        let gcode16 = round_word(l_gcode);
        st.lp_dmem.tilt_code =
            est_tilt2(&exc[at..], gain_pit, &code, l_gcode, &mut voice_fac, shift);

        // Update memory of the weighting filter
        let last = L_SUBFR as usize - 1;
        let mut l_tmp = l_mult(gcode16, y2[last]);
        l_tmp = l_shl(l_tmp, add(5, shift));
        l_tmp = l_negate(l_tmp);
        l_tmp = l_mac(l_tmp, xn[last], 16384);
        l_tmp = l_msu(l_tmp, y1[last], gain_pit);
        l_tmp = l_shl(l_tmp, sub(1, shift));
        st.lp_dmem.mem_w0 = round_word(l_tmp); // Q_new-1

        // Construct adaptive part of the excitation. Save the non-enhanced excitation for FEC_exc
        if norm_s(gain_pit) == 0 {
            for i in 0..L_SUBFR as usize {
                exc2[subframe + i] = round_word(l_shl(l_mult(gain_pit, exc[at + i]), 1));
            }
        } else {
            let gain_pit_x2 = shl(gain_pit, 1);
            for i in 0..L_SUBFR as usize {
                exc2[subframe + i] = mult_r(gain_pit_x2, exc[at + i]);
            }
        }

        // Construct the excitation
        for i in 0..L_SUBFR as usize {
            let mut l_tmp = l_mult(gcode16, code[i]);
            l_tmp = l_shl(l_tmp, 5);
            l_tmp = l_mac(l_tmp, exc[at + i], gain_pit);
            l_tmp = l_shl(l_tmp, 1); // saturation can occur here
            exc[at + i] = round_word(l_tmp);
        }

        // Add the ACELP pre-quantizer contribution
        if core_brate > i32::from(ACELP_24K40) {
            let tmp1 = add(16 - (2 + Q_AVQ_OUT_DEC + 1), q_new);
            for i in 0..L_SUBFR as usize {
                let l_tmp = l_mult(gain_pre_q, code_pre_q[i]); // Q2 + Q10 -> Q13
                let l_tmp = l_shl(l_tmp, tmp1); // Q16 + Q_exc
                let tmp = round_word(l_tmp);
                exc2[subframe + i] = add(exc2[subframe + i], tmp);
                exc[at + i] = add(exc[at + i], tmp);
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

    while unbits_pi > 0 {
        let i = unbits_pi.min(16);
        push_indice(st, IND_UNUSED, 0, i);
        unbits_pi -= i;
    }

    // signal the subframe of the first glottal impulse
    if sub(l_frame, L_FRAME) == 0 {
        let bits: &[u16] = if sub(tc_subfr, TC_0_0) == 0 {
            &[1]
        } else if sub(tc_subfr, TC_0_64) == 0 {
            &[0, 1, 0, 1]
        } else if sub(tc_subfr, TC_0_128) == 0 {
            &[0, 1, 0, 0]
        } else if sub(tc_subfr, TC_0_192) == 0 {
            &[0, 1, 1]
        } else if sub(tc_subfr, L_SUBFR) == 0 {
            &[0, 0, 1]
        } else if sub(tc_subfr, 2 * L_SUBFR) == 0 {
            &[0, 0, 0, 1]
        } else if sub(tc_subfr, 3 * L_SUBFR) == 0 {
            &[0, 0, 0, 0]
        } else {
            &[]
        };
        for &bit in bits {
            push_indice(st, IND_TC_SUBFR, bit, 1);
        }
    } else {
        // L_frame == L_FRAME16k
        let signal: &[(u16, i16)] = if tc_subfr == 0 {
            &[(0, 2)]
        } else if sub(tc_subfr, L_SUBFR) == 0 {
            &[(1, 2)]
        } else if sub(tc_subfr, 2 * L_SUBFR) == 0 {
            &[(2, 2)]
        } else if sub(tc_subfr, 3 * L_SUBFR) == 0 {
            &[(3, 2), (0, 1)]
        } else if sub(tc_subfr, 4 * L_SUBFR) == 0 {
            &[(3, 2), (1, 1)]
        } else {
            &[]
        };
        for &(value, nb_bits) in signal {
            push_indice(st, IND_TC_SUBFR, value, nb_bits);
        }
    }

    st.prev_ppp_gain_pit = gain_pit;
    st.prev_tilt_code = st.lp_dmem.tilt_code;
    Ok(tc_subfr)
}
