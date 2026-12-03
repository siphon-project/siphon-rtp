//! TS 26.442 `lib_enc/enc_nelp_fx.c`: encoding of the unvoiced frames of SC-VBR with NELP (noise
//! excited linear prediction, TS 26.445 §5.2.3.5): the residual's gains are quantised by
//! [`nelp_encoder`], and the synthesis filter memories are run over the excitation they give.

use crate::evs::cnst::{
    L_FRAME, L_SUBFR, L_SUBFR_Q6, M, NB, NB_SUBFR16K, NELP_LP_ORDER, TILT_FAC_FX,
};
use crate::evs::com::swb_tbe_com::interp_code_5over2;
use crate::evs::com::syn_filt::syn_filt_s;
use crate::evs::com::tools::{copy, pz_filter_sp, scale_sig, set16};
use crate::evs::enc::find_tar::find_targets;
use crate::evs::enc::nelp_enc::nelp_encoder;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{DEN_NELP_LP_FX, NUM_NELP_LP_FX};
use crate::itu::basic_ops::{shr, sub};

/// `encod_nelp_fx`: encode a SC-VBR unvoiced frame with NELP. The residual `res` (Q`q_new`) is
/// low-pass filtered in place for NB input at 16 kHz or more; `exc` (from `exc_at`) gets the NELP
/// excitation, `exc2` its copy, `synth` the core synthesis, `bwe_exc` (from `bwe_exc_at`) the
/// excitation for the SWB TBE and `voice_factors` is cleared. `speech` / `speech_at` is the input
/// speech with its history. The reference's `mem` argument is always the encoder's own `LPDmem`,
/// used through `st`.
#[allow(clippy::too_many_arguments)]
pub fn encod_nelp(
    st: &mut EncoderState,
    speech: &[i16],
    speech_at: usize,
    aw: &[i16],
    aq: &[i16],
    res: &mut [i16],
    synth: &mut [i16],
    tmp_noise: &mut i16,
    exc: &mut [i16],
    exc_at: usize,
    exc2: &mut [i16],
    pitch_buf: &mut [i16],
    voice_factors: &mut [i16],
    bwe_exc: &mut [i16],
    bwe_exc_at: usize,
    q_new: i16,
    shift: i16,
) {
    let mut xn = [0_i16; L_SUBFR as usize]; // Target vector for pitch search
    let mut h1 = [0_i16; L_SUBFR as usize]; // Impulse response vector
    let mut exc_nelp = [0_i16; L_FRAME as usize];
    let mut q_new = q_new;
    let saved_q_new = q_new;
    let mut reduce_gains: i16 = 0;

    if sub(st.bwidth, NB) == 0 && st.input_fs >= 16000 {
        if st.last_nelp_mode == 0 {
            set16(&mut st.nelp_lp_fit_mem, 0, NELP_LP_ORDER * 2);
        }
        scale_sig(
            &mut st.nelp_lp_fit_mem,
            NELP_LP_ORDER * 2,
            sub(q_new, st.prev_q_new),
        );

        // the reference filters the residual in place
        let mut input = [0_i16; L_FRAME as usize];
        input.copy_from_slice(&res[..L_FRAME as usize]);
        pz_filter_sp(
            &NUM_NELP_LP_FX,
            &DEN_NELP_LP_FX,
            &input,
            res,
            &mut st.nelp_lp_fit_mem,
            NELP_LP_ORDER,
            NELP_LP_ORDER,
            L_FRAME,
            3,
        ); // 16-Q of filter coeff
    }

    let mut p_aw = 0_usize;
    let mut p_aq = 0_usize;
    let mut pt_pitch = 0_usize;

    let mut i_subfr: i16 = 0;
    while i_subfr < L_FRAME {
        let subframe = i_subfr as usize;

        // - Bandwidth expansion of A(z) filter coefficients
        // - Find the excitation search target "xn" and innovation
        // target in residual domain "cn"
        // - Compute impulse response, h1[], of weighted synthesis filter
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

        if i_subfr == 0 {
            if sub(st.local_vad, 1) == 0 && sub(st.bwidth, NB) == 0 {
                reduce_gains = 1;
            }

            nelp_encoder(st, res, &mut exc_nelp, &mut q_new, reduce_gains);

            scale_sig(&mut exc_nelp, L_FRAME, sub(saved_q_new, q_new));
        }

        *tmp_noise = 0;

        // Synthesize speech to update mem_syn[]. Update A(z) filters
        syn_filt_s(
            1,
            &aq[p_aq..],
            M,
            &exc_nelp[subframe..],
            &mut synth[subframe..],
            L_SUBFR,
            &mut st.lp_dmem.mem_syn,
            1,
        );

        p_aw += M as usize + 1;
        p_aq += M as usize + 1;
        pitch_buf[pt_pitch] = L_SUBFR_Q6;
        pt_pitch += 1;
        i_subfr += L_SUBFR;
    }

    copy(&exc_nelp, &mut exc[exc_at..], L_FRAME);

    // Updates: last value of new target is stored in mem_w0
    st.lp_dmem.mem_w0 = sub(
        shr(xn[L_SUBFR as usize - 1], shift),
        shr(exc[exc_at + L_FRAME as usize - 1], 1),
    ); // Q_new-1
    st.lp_dmem.tilt_code = 0; // purely unvoiced
    st.prev_tilt_code = st.lp_dmem.tilt_code;

    copy(&exc[exc_at..], exc2, L_FRAME);

    st.prev_ppp_gain_pit = 0;

    st.dm.prev_state = 0;
    st.dm.prev_gain_pit[0] = st.prev_ppp_gain_pit;

    for j in 1..5 {
        st.dm.prev_gain_pit[j] = st.dm.prev_gain_pit[j - 1];
    }

    interp_code_5over2(exc2, &mut bwe_exc[bwe_exc_at..], L_FRAME);
    set16(voice_factors, 0, NB_SUBFR16K);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::WB;

    fn state(bwidth: i16) -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.bwidth = bwidth;
        st.input_fs = 16000;
        st
    }

    /// A NELP frame of the given residual through `encod_nelp`; the outputs.
    struct Frame {
        res: [i16; 256],
        syn: [i16; 256],
        exc: [i16; 320 + 256 + 1],
        exc2: [i16; 256],
        bwe_exc: [i16; 578 + 640],
        pitch_buf: [i16; 5],
        voice_factors: [i16; 5],
        tmp_noise: i16,
    }

    fn run(st: &mut EncoderState, res: [i16; 256], q_new: i16) -> Frame {
        let mut frame = Frame {
            res,
            syn: [0; 256],
            exc: [0; 320 + 256 + 1],
            exc2: [0; 256],
            bwe_exc: [0; 578 + 640],
            pitch_buf: [9; 5],
            voice_factors: [9; 5],
            tmp_noise: 7,
        };
        let speech = [0_i16; 16 + 256];
        let mut a = [0_i16; 4 * 17];
        for subframe in a.chunks_mut(17) {
            subframe[0] = 4096;
        }
        encod_nelp(
            st,
            &speech,
            16,
            &a,
            &a,
            &mut frame.res,
            &mut frame.syn,
            &mut frame.tmp_noise,
            &mut frame.exc,
            320,
            &mut frame.exc2,
            &mut frame.pitch_buf,
            &mut frame.voice_factors,
            &mut frame.bwe_exc,
            578,
            q_new,
            0,
        );
        frame
    }

    fn noise() -> [i16; 256] {
        let mut seed = 12345_u32;
        let mut res = [0_i16; 256];
        for value in &mut res {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            *value = ((seed >> 16) as i16) >> 4;
        }
        res
    }

    #[test]
    fn a_nelp_frame_sets_the_subframe_pitch_and_clears_the_voicing() {
        let mut st = state(WB);
        let frame = run(&mut st, noise(), 3);
        assert_eq!(&frame.pitch_buf[..4], &[4096; 4]);
        // the fifth value belongs to the 16 kHz subframes: untouched
        assert_eq!(frame.pitch_buf[4], 9);
        assert_eq!(frame.voice_factors, [0; 5]);
        assert_eq!(frame.tmp_noise, 0);
    }

    #[test]
    fn the_excitation_of_the_frame_is_the_nelp_excitation_and_its_copy() {
        let mut st = state(WB);
        let frame = run(&mut st, noise(), 3);
        assert!(frame.exc[320..320 + 256].iter().any(|&value| value != 0));
        assert_eq!(&frame.exc[320..320 + 256], &frame.exc2[..]);
        // the synthesis memories follow
        assert!(frame.syn.iter().any(|&value| value != 0));
    }

    #[test]
    fn a_nelp_frame_resets_the_pitch_gain_memories_of_the_other_coders() {
        let mut st = state(WB);
        st.prev_ppp_gain_pit = 1234;
        st.prev_tilt_code = 77;
        st.dm.prev_state = 5;
        st.dm.prev_gain_pit = [1, 2, 3, 4, 5, 6];
        st.lp_dmem.tilt_code = 99;
        run(&mut st, noise(), 3);
        assert_eq!(
            (
                st.prev_ppp_gain_pit,
                st.prev_tilt_code,
                st.lp_dmem.tilt_code
            ),
            (0, 0, 0)
        );
        assert_eq!(st.dm.prev_state, 0);
        assert_eq!(&st.dm.prev_gain_pit[..5], &[0; 5]);
        assert_eq!(st.dm.prev_gain_pit[5], 6);
    }

    #[test]
    fn narrowband_input_at_16_khz_is_low_pass_filtered_in_place() {
        let mut st = state(NB);
        let input = noise();
        let frame = run(&mut st, input, 3);
        assert_ne!(frame.res, input);
        // 8 kHz input is not
        let mut st = state(NB);
        st.input_fs = 8000;
        let frame = run(&mut st, input, 3);
        assert_eq!(frame.res, input);
    }

    #[test]
    fn the_gain_indices_of_the_frame_are_written() {
        let mut st = state(WB);
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        run(&mut st, noise(), 3);
        use crate::evs::cnst::{IND_IG1, IND_IG2A, IND_IG2B, IND_NELP_FID};
        for (id, width) in [
            (IND_IG1, 5),
            (IND_IG2A, 6),
            (IND_IG2B, 6),
            (IND_NELP_FID, 2),
        ] {
            assert_eq!(st.ind_list[id as usize].nb_bits, width, "{id}");
        }
    }
}
