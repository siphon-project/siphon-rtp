//! TS 26.442 `lib_enc/enc_amr_wb_fx.c`: encoding of the excitation signal in AMR-WB IO mode
//! (`encod_amr_wb_fx`).
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

use crate::evs::cnst::{
    ACELP_23K85, IND_HF_GAIN_MODIFICATION, IND_LP_FILT_SELECT, L_FRAME, L_INTERPOL2, L_SUBFR,
    L_SUBFR16K, M, MODE1, NORMAL_OPERATION, PIT_MAX, PIT_MIN, PIT_UP_SAMP, TILT_FAC_FX,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::est_tilt::est_tilt2;
use crate::evs::com::pred_lt4::pred_lt4;
use crate::evs::com::syn_filt::syn_filt_s;
use crate::evs::com::tools::{copy, copy_scale_sig, scale_sig, set16};
use crate::evs::enc::find_tar::find_targets;
use crate::evs::enc::gain_enc::gain_enc_amr_wb;
use crate::evs::enc::gp_clip::{gp_clip, gp_clip_test_gain_pit};
use crate::evs::enc::hf_cod_amrwb::hf_cod;
use crate::evs::enc::inov_enc::inov_encode;
use crate::evs::enc::lp_exc_e::lp_filt_exc_enc;
use crate::evs::enc::pit_enc::pit_encode;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::PITCH_INTER4_2;
use crate::itu::basic_ops::{add, l_mac, l_msu, l_mult, l_negate, l_shl, round_word, shl, sub};

/// `encod_amr_wb_fx`: encode the excitation signal in AMR-WB IO mode, frame by frame of four
/// subframes. The reference's `mem` is always `&st->LPDmem`, so the function works on the state's
/// own.
///
/// `speech` is the input frame as `speech[speech_at..]` (the filters read 16 samples before it),
/// `exc` the excitation buffer with its `L_EXC_MEM` history before `exc_at`, `res` the residual of
/// the frame, `syn` the core synthesis (output), `exc2` the enhanced excitation (output),
/// `pitch_buf` the pitch of each subframe (output), `hf_gain` the HF gain indices (output) and
/// `speech16k` the input at 16 kHz (`speech16k[0..]` is the frame).
pub fn encod_amr_wb(
    st: &mut EncoderState,
    speech: &[i16],
    speech_at: usize,
    aw: &[i16],
    aq: &[i16],
    pitch: &[i16],
    voicing: &[i16],
    res: &[i16],
    syn: &mut [i16],
    exc: &mut [i16],
    exc_at: usize,
    exc2: &mut [i16],
    pitch_buf: &mut [i16],
    hf_gain: &mut [i16],
    speech16k: &[i16],
    shift: i16,
    q_new: i16,
) {
    let mut xn = [0i16; L_SUBFR as usize]; // Target vector for pitch search
    let mut xn2 = [0i16; L_SUBFR as usize]; // Target vector for codebook search
    let mut cn = [0i16; L_SUBFR as usize]; // Target vector in residual domain
    let mut h1 = [0i16; L_SUBFR as usize + M as usize + 1]; // Impulse response vector
    let mut h2 = [0i16; L_SUBFR as usize + M as usize + 1]; // Impulse response vector
    let mut code = [0i16; L_SUBFR as usize]; // Fixed codebook excitation
    let mut y1 = [0i16; L_SUBFR as usize]; // Filtered adaptive excitation
    let mut y2 = [0i16; L_SUBFR as usize]; // Filtered algebraic excitation
    let mut gain_pit: i16 = 0; // Pitch gain
    let mut voice_fac: i16 = 0; // Voicing factor
    let mut gain_code: i32 = 0; // Gain of code
    let mut gain_inov: i16 = 0; // innovation gain
    let mut t0: i16 = 0; // close loop integer pitch and fractional part
    let mut t0_frac: i16 = 0;
    let mut g_corr = [0i16; 10]; // ACELP correl, values + gain pitch
    let mut norm_gain_code: i32 = 0;
    let mut lp_flag: i16 = 0;
    let mut unbits: i16 = 0;
    let mut t_op = [0i16; 3]; // pitch period for quantization

    // Initializations
    set16(&mut y2, 0, L_SUBFR);
    set16(&mut code, 0, L_SUBFR);

    let mut pitch_limit_flag: i16 = 0; // always restrained pitch Q range in IO mode
    let mut t0_max = PIT_MAX;
    let mut t0_min = PIT_MIN;

    let shift_wsp = add(q_new, shift);

    copy(pitch, &mut t_op, 2);
    if sub(t_op[0], PIT_MIN) <= 0 {
        t_op[0] = shl(t_op[0], 1);
    }
    if sub(t_op[1], PIT_MIN) <= 0 {
        t_op[1] = shl(t_op[1], 1);
    }

    // ACELP subframe loop
    let mut i_subfr: i16 = 0;
    let mut subframe = 0usize;
    while i_subfr < L_FRAME {
        let p_aw = &aw[subframe * (M as usize + 1)..];
        let p_aq = &aq[subframe * (M as usize + 1)..];
        let at = exc_at + i_subfr as usize;

        // Bandwidth expansion of A(z) filter coefficients
        // Find the the excitation search target "xn" and innovation target in residual domain "cn"
        // Compute impulse response, h1[], of weighted synthesis filter
        copy(&res[i_subfr as usize..], &mut exc[at..], L_SUBFR);

        find_targets(
            speech,
            speech_at,
            &st.lp_dmem.mem_syn,
            i_subfr,
            &mut st.lp_dmem.mem_w0,
            p_aq,
            res,
            L_SUBFR,
            p_aw,
            TILT_FAC_FX,
            &mut xn,
            Some(&mut cn),
            &mut h1,
        );

        copy_scale_sig(&h1, &mut h2, L_SUBFR, -2);
        scale_sig(&mut h1, L_SUBFR, add(1, shift)); // set h1[] in Q14 with scaling for convolution

        // scaling of xn[] to limit dynamic at 12 bits
        scale_sig(&mut xn, L_SUBFR, shift);

        // Close-loop pitch search and quantization
        // Adaptive exc. construction
        let core_brate = st.core_brate;
        pitch_buf[subframe] = pit_encode(
            st,
            core_brate,
            1,
            L_FRAME,
            -1,
            &mut pitch_limit_flag,
            i_subfr,
            exc,
            exc_at,
            L_SUBFR,
            &t_op,
            &mut t0_min,
            &mut t0_max,
            &mut t0,
            &mut t0_frac,
            &h1,
            &xn,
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

        // Gain clipping test to avoid unstable synthesis on frame erasure or in case of
        // floating point encoder & fixed p. decoder
        let clip_gain = gp_clip(
            core_brate,
            voicing,
            i_subfr,
            0,
            &xn,
            &mut st.clip_var,
            sub(shift_wsp, 1),
        );

        // LP filtering of the adaptive excitation, codebook target computation
        let lp_select = lp_filt_exc_enc(
            MODE1,
            core_brate,
            1,
            -1,
            i_subfr,
            exc,
            exc_at,
            &h1,
            &xn,
            &mut y1,
            &mut xn2,
            L_SUBFR,
            L_FRAME,
            &mut g_corr,
            clip_gain,
            &mut gain_pit,
            &mut lp_flag,
        );

        if sub(lp_flag, NORMAL_OPERATION) == 0 {
            push_indice(st, IND_LP_FILT_SELECT, lp_select as u16, 1);
        }

        // Innovation encoding
        let last_l_frame = st.last_l_frame;
        let tilt_code = st.lp_dmem.tilt_code;
        inov_encode(
            st,
            core_brate,
            1,
            L_FRAME,
            last_l_frame,
            -1,
            -1,
            0,
            i_subfr,
            -1,
            p_aq,
            gain_pit,
            &mut cn,
            &exc[exc_at..],
            &mut h2,
            tilt_code,
            pitch_buf[subframe],
            &xn2,
            &mut code,
            &mut y2,
            &mut unbits,
            shift,
        );

        // Gain encoding
        // Pitch gain clipping test
        // Estimate spectrum tilt and voicing
        gain_enc_amr_wb(
            st,
            &xn,
            shift_wsp,
            &y1,
            &y2,
            &code,
            core_brate,
            &mut gain_pit,
            &mut gain_code,
            &mut gain_inov,
            &mut norm_gain_code,
            &g_corr,
            clip_gain,
        );

        gp_clip_test_gain_pit(core_brate, gain_pit, &mut st.clip_var);
        let lgcode = l_shl(gain_code, q_new); // scaled gain_code with Qnew -> Q16
        let gcode16 = round_word(lgcode);

        st.lp_dmem.tilt_code =
            est_tilt2(&exc[at..], gain_pit, &code, lgcode, &mut voice_fac, shift);

        for i in 0..L_SUBFR as usize {
            exc2[i + i_subfr as usize] = round_word(l_shl(l_mult(gain_pit, exc[i + at]), 1));
        }

        // Update memory of the weighting filter
        // st->mem_w0 = xn[L_SUBFR-1] - gain_pit * y1[L_SUBFR-1] - gain_code * y2[L_SUBFR-1];
        let last = L_SUBFR as usize - 1;
        let mut ltmp = l_mult(gcode16, y2[last]);
        ltmp = l_shl(ltmp, add(5, shift));
        ltmp = l_negate(ltmp);
        ltmp = l_mac(ltmp, xn[last], 16384);
        ltmp = l_msu(ltmp, y1[last], gain_pit);
        ltmp = l_shl(ltmp, sub(1, shift));
        st.lp_dmem.mem_w0 = round_word(ltmp); // Q_new-1

        // Find the total excitation
        for i in 0..L_SUBFR as usize {
            let mut l_tmp = l_mult(gcode16, code[i]);
            l_tmp = l_shl(l_tmp, 5);
            l_tmp = l_mac(l_tmp, exc[i + at], gain_pit);
            l_tmp = l_shl(l_tmp, 1); // saturation can occur here
            exc[i + at] = round_word(l_tmp);
        }

        // Synthesize speech to update mem_syn[]
        // Update A(z) filters
        syn_filt_s(
            1,
            p_aq,
            M,
            &exc[at..],
            &mut syn[i_subfr as usize..],
            L_SUBFR,
            &mut st.lp_dmem.mem_syn,
            1,
        );

        // HF gain modification factors at 23.85 kbps
        if core_brate == i32::from(ACELP_23K85) {
            if st.input_fs >= 16000 {
                let q_syn = st.q_syn;
                let hangover_cnt = st.hangover_cnt;
                hf_cod(
                    core_brate,
                    &speech16k[(i_subfr as usize * L_SUBFR16K as usize / L_SUBFR as usize)..],
                    aq,
                    &exc[at..],
                    &mut syn[i_subfr as usize..],
                    &mut st.seed2_enc,
                    &mut st.mem_hp400_enc,
                    &mut st.mem_syn_hf_enc,
                    &mut st.mem_hf_enc,
                    &mut st.mem_hf2_enc,
                    hangover_cnt,
                    &mut st.gain_alpha,
                    &mut hf_gain[subframe],
                    add(q_new, 1),
                    q_syn,
                );
            }

            push_indice(st, IND_HF_GAIN_MODIFICATION, hf_gain[subframe] as u16, 4);
        }

        i_subfr += L_SUBFR;
        subframe += 1;
    }
}

#[cfg(test)]
mod tests {
    // `encod_amr_wb` is proven on the whole encoder state against the reference, frame by frame,
    // by `tests/evs_fn_oracle/enc_amr_wb_lockstep.rs`, and on the bitstream of all 477 AMR-WB IO
    // sequences by `tests/evs_enc_conformance.rs`. Its callees have their own oracles.
    use super::*;
    use crate::evs::cnst::L_EXC;

    #[test]
    fn the_subframe_loop_fills_every_subframe_of_the_frame_outputs() {
        let mut st = Box::new(EncoderState::zeroed());
        st.input_fs = 16000;
        st.core_brate = 6600;
        st.total_brate = 6600;
        st.last_l_frame = L_FRAME;
        let speech = [0i16; 16 + L_FRAME as usize];
        let aw = [0i16; 4 * (M as usize + 1)];
        let aq = [0i16; 4 * (M as usize + 1)];
        let res = [0i16; L_FRAME as usize];
        let mut syn = [1i16; L_FRAME as usize];
        let mut exc = [0i16; L_EXC as usize];
        let mut exc2 = [1i16; L_FRAME as usize];
        let mut pitch_buf = [-1i16; 4];
        let mut hf_gain = [0i16; 4];
        encod_amr_wb(
            &mut st,
            &speech,
            16,
            &aw,
            &aq,
            &[100, 100, 100],
            &[0; 3],
            &res,
            &mut syn,
            &mut exc,
            320,
            &mut exc2,
            &mut pitch_buf,
            &mut hf_gain,
            &[0; 320],
            0,
            0,
        );
        // a silent frame still codes a pitch lag and an innovation in every one of the four subframes
        assert!(pitch_buf.iter().all(|&lag| lag != -1));
        // the 95 bits of the four subframes of 6.6 kbit/s (the caller adds the 36 ISF bits and the VAD bit)
        assert_eq!(st.nb_bits_tot, 95);
    }
}
