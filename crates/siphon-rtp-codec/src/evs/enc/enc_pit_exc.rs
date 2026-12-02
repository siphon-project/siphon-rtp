//! TS 26.442 `lib_enc/enc_pit_exc_fx.c`: the pitch contribution of the generic audio (GSC) coder
//! (TS 26.445 §5.2.3.1.4): the closed-loop pitch search and the adaptive excitation over the
//! frame, with the pitch gain quantised on its own (or, in noisy speech, with the innovation).

use crate::evs::cnst::{
    ACELP_7K20, AUDIO, GENERIC, IND_LP_FILT_SELECT, IND_PIT_IDX, LOCAL_CT, L_FRAME, L_INTERPOL2,
    L_SUBFR, M, MODE1, NORMAL_OPERATION, PIT_MAX, PIT_MIN, PIT_UP_SAMP, WB,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::est_tilt::est_tilt2;
use crate::evs::com::pred_lt4::pred_lt4;
use crate::evs::com::syn_filt::syn_filt_s;
use crate::evs::com::tools::{copy, copy_scale_sig, scale_sig, vquant};
use crate::evs::enc::find_tar::find_targets;
use crate::evs::enc::gain_enc::gain_enc_mless;
use crate::evs::enc::gp_clip::{gp_clip, gp_clip_test_gain_pit};
use crate::evs::enc::inov_enc::inov_encode;
use crate::evs::enc::lp_exc_e::lp_filt_exc_enc;
use crate::evs::enc::pit_enc::pit_encode;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{DIC_GP_FX, MEAN_GP_FX, PITCH_INTER4_2};
use crate::itu::basic_ops::{
    add, div_s, extract_l, l_mac, l_msu, l_mult, l_negate, l_shl, mult_r, round_word, shl, sub,
};

/// `enc_pit_exc_fx`: encode the pitch contribution of the frame in `nb_subfr` subframes (1, 2 or
/// 4): `exc` (from `exc_at`, the history before it being read, and one sample past the frame) is the
/// adaptive excitation, `synth`
/// the synthesis it produces, `pitch_buf` the floating pitch per 64-sample subframe, `t0` /
/// `t0_frac` the closed-loop pitch of the last subframe (in/out), `gpit` the mean pitch gain
/// (Q15, in/out) and `saved_bit_pos` the position in the bitstream before the pitch contribution.
/// The reference's `mem` argument is always the encoder's own `LPDmem`, used through `st`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn enc_pit_exc(
    st: &mut EncoderState,
    speech: &[i16],
    speech_at: usize,
    aw: &[i16],
    aq: &[i16],
    es_pred: i16,
    t_op: &[i16],
    voicing: &[i16],
    res: &[i16],
    synth: &mut [i16],
    exc: &mut [i16],
    exc_at: usize,
    t0: &mut i16,
    t0_frac: &mut i16,
    pitch_buf: &mut [i16],
    nb_subfr: i16,
    gpit: &mut i16,
    saved_bit_pos: &mut i16,
    q_new: i16,
    shift: i16,
) {
    let mut xn = [0i16; crate::evs::cnst::PIT_EXC_L_SUBFR as usize];
    let mut xn2 = [0i16; crate::evs::cnst::PIT_EXC_L_SUBFR as usize];
    let mut h1 = [0i16; crate::evs::cnst::PIT_EXC_L_SUBFR as usize + M as usize + 1];
    let mut h2 = [0i16; crate::evs::cnst::PIT_EXC_L_SUBFR as usize + M as usize + 1];
    let mut y1 = [0i16; crate::evs::cnst::PIT_EXC_L_SUBFR as usize];
    let mut code = [0i16; L_SUBFR as usize];
    let mut y2 = [0i16; L_SUBFR as usize];
    let mut cn1 = [0i16; L_SUBFR as usize];
    let mut voice_fac: i16 = 0;
    let mut gain_code: i32 = 0;
    let mut gain_inov: i16 = 0;
    let mut gain_pit: i16 = 0;
    let mut g_corr = [0i16; 10];
    let mut unbits_pi: i16 = 0;
    let mut norm_gain_code: i32 = 0;
    let mut lp_flag: i16 = 0;
    let mut pitch_limit_flag: i16 = 1;
    let (mut t0_min, mut t0_max) = (PIT_MIN, PIT_MAX);
    let mut cum_gpit: i16 = 0;

    let (local_br, pitch_ct, pitch_br) = if st.gsc_noisy_speech != 0 {
        (ACELP_7K20, GENERIC, i32::from(ACELP_7K20))
    } else {
        (ACELP_7K20, AUDIO, i32::from(extract_l(st.core_brate)))
    };

    let l_subfr = mult_r(L_FRAME, div_s(1, nb_subfr));
    *saved_bit_pos = st.next_bit_pos;
    let use_cn = sub(l_subfr, L_SUBFR) == 0;

    let mut p_aw = 0usize;
    let mut p_aq = 0usize;
    let mut pt_pitch = 0usize;
    let shift_wsp = add(q_new, shift);

    // ACELP subframe loop
    let mut i_subfr: i16 = 0;
    while i_subfr < L_FRAME {
        let subframe = i_subfr as usize;
        let at = exc_at + subframe;
        let core_brate = st.core_brate;

        // Find the excitation search target "xn" and innovation target in residual domain "cn",
        // compute the impulse response, h1[], of the weighted synthesis filter
        copy(&res[subframe..], &mut exc[at..], l_subfr);
        let preemph_fac = st.preemph_fac;
        find_targets(
            speech,
            speech_at,
            &st.lp_dmem.mem_syn,
            i_subfr,
            &mut st.lp_dmem.mem_w0,
            &aq[p_aq..],
            res,
            l_subfr,
            &aw[p_aw..],
            preemph_fac,
            &mut xn,
            if use_cn { Some(&mut cn1) } else { None },
            &mut h1,
        );
        copy_scale_sig(&h1, &mut h2, l_subfr, -2);
        scale_sig(&mut h1, l_subfr, add(1, shift)); // set h1[] in Q14 with scaling for convolution
        scale_sig(&mut xn, l_subfr, shift);

        // Close-loop pitch search and quantization, adaptive exc. construction
        pitch_buf[pt_pitch] = pit_encode(
            st,
            pitch_br,
            0,
            L_FRAME,
            pitch_ct,
            &mut pitch_limit_flag,
            i_subfr,
            exc,
            exc_at,
            l_subfr,
            t_op,
            &mut t0_min,
            &mut t0_max,
            t0,
            t0_frac,
            &h1,
            &xn,
        );

        // Find adaptive exitation
        pred_lt4(
            exc,
            at,
            *t0,
            *t0_frac,
            l_subfr + 1,
            &PITCH_INTER4_2,
            L_INTERPOL2,
            PIT_UP_SAMP,
        );

        // Gain clipping test to avoid unstable synthesis on frame erasure or in case of floating
        // point encoder & fixed p. decoder
        let clip_gain = gp_clip(
            core_brate,
            voicing,
            i_subfr,
            AUDIO,
            &xn,
            &mut st.clip_var,
            sub(shift_wsp, 1),
        );

        // Codebook target computation (No LP filtering of the adaptive excitation)
        let lp_select = lp_filt_exc_enc(
            MODE1,
            core_brate,
            0,
            AUDIO,
            i_subfr,
            exc,
            exc_at,
            &h1,
            &xn,
            &mut y1,
            &mut xn2,
            l_subfr,
            L_FRAME,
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
        let gpit_tmp = gain_pit;

        if st.gsc_noisy_speech == 0 || sub(l_subfr, L_SUBFR) != 0 {
            let mut gain = [gain_pit];
            let pit_idx = vquant(&mut gain, Some(&MEAN_GP_FX), &DIC_GP_FX, 1, 16);
            gain_pit = gain[0];
            push_indice(st, IND_PIT_IDX, pit_idx as u16, 4);
        } else {
            // Innovation & gain encoding
            copy_scale_sig(&h1, &mut h2, l_subfr, sub(-2 - 1, shift));
            let last_l_frame = st.last_l_frame;
            let tilt_code = st.lp_dmem.tilt_code;
            inov_encode(
                st,
                i32::from(local_br),
                0,
                L_FRAME,
                last_l_frame,
                LOCAL_CT,
                WB,
                1,
                i_subfr,
                -1,
                &aq[p_aq..],
                gain_pit,
                &mut cn1,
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
            gain_enc_mless(
                st,
                i32::from(local_br),
                L_FRAME,
                LOCAL_CT,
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

        gp_clip_test_gain_pit(core_brate, gain_pit, &mut st.clip_var);

        let l_gcode = l_shl(gain_code, q_new); // scaled gain_code with Qnew -> Q16
        let gcode16 = round_word(l_gcode);
        let last = l_subfr as usize - 1;
        if st.gsc_noisy_speech != 0 {
            st.lp_dmem.tilt_code =
                est_tilt2(&exc[at..], gain_pit, &code, l_gcode, &mut voice_fac, shift);

            // Update memory of the weighting filter
            let mut l_tmp = l_mult(gcode16, y2[last]);
            l_tmp = l_shl(l_tmp, add(5, shift));
            l_tmp = l_negate(l_tmp);
            l_tmp = l_mac(l_tmp, xn[last], 16384);
            l_tmp = l_msu(l_tmp, y1[last], gain_pit);
            l_tmp = l_shl(l_tmp, sub(1, shift));
            st.lp_dmem.mem_w0 = round_word(l_tmp); // Q_new-1

            // Construct adaptive part of the excitation. Save the non-enhanced excitation for
            // FEC_exc
            for i in 0..l_subfr as usize {
                let mut l_tmp = l_mult(gcode16, code[i]);
                l_tmp = l_shl(l_tmp, 5);
                l_tmp = l_mac(l_tmp, exc[at + i], gain_pit);
                l_tmp = l_shl(l_tmp, 1); // saturation can occur here
                exc[at + i] = round_word(l_tmp);
            }
        } else {
            st.lp_dmem.tilt_code = 0;

            let mut l_tmp = l_mult(xn[last], 16384);
            l_tmp = l_msu(l_tmp, y1[last], gain_pit);
            l_tmp = l_shl(l_tmp, sub(1, shift));
            st.lp_dmem.mem_w0 = round_word(l_tmp); // Q_new-1

            for i in 0..l_subfr as usize {
                let mut l_tmp = l_mult(exc[at + i], gain_pit);
                l_tmp = l_shl(l_tmp, 1); // saturation can occur here
                exc[at + i] = round_word(l_tmp);
            }
        }

        // Synthesize speech to update mem_syn[]. Update A(z) filters
        syn_filt_s(
            1,
            &aq[p_aq..],
            M,
            &exc[at..],
            &mut synth[subframe..],
            l_subfr,
            &mut st.mem_syn_tmp,
            1,
        );
        if sub(l_subfr, 2 * L_SUBFR) == 0 {
            if i_subfr == 0 {
                cum_gpit = mult_r(gpit_tmp, 16384);
            } else {
                cum_gpit = add(cum_gpit, mult_r(gpit_tmp, 16384));
            }
            p_aw += 2 * (M as usize + 1);
            p_aq += 2 * (M as usize + 1);
            pt_pitch += 1;
            pitch_buf[pt_pitch] = pitch_buf[pt_pitch - 1];
            pt_pitch += 1;
        } else if sub(l_subfr, 4 * L_SUBFR) == 0 {
            cum_gpit = gpit_tmp;
            for _ in 0..3 {
                pt_pitch += 1;
                pitch_buf[pt_pitch] = pitch_buf[pt_pitch - 1];
            }
            pt_pitch += 1;
            p_aw += 4 * (M as usize + 1);
            p_aq += 4 * (M as usize + 1);
        } else {
            if i_subfr == 0 {
                cum_gpit = mult_r(gpit_tmp, 8192);
            } else {
                cum_gpit = add(cum_gpit, mult_r(gpit_tmp, 8192));
            }
            pt_pitch += 1;
            p_aw += M as usize + 1;
            p_aq += M as usize + 1;
        }
        i_subfr = add(i_subfr, l_subfr);
    }

    cum_gpit = shl(cum_gpit, 1); // Q15
    *gpit = round_word(l_mac(l_mult(3277, *gpit), 29491, cum_gpit)); // Q15
}
