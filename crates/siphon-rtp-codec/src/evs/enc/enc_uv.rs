//! TS 26.442 `lib_enc/enc_uv_fx.c`: encoding of unvoiced (UC) frames with the Gaussian codebook
//! (TS 26.445 §5.2.3.1.5).

use crate::evs::cnst::{L_FRAME, L_SUBFR, M};
use crate::evs::com::swb_tbe_com::interp_code_5over2;
use crate::evs::com::syn_filt::syn_filt_s;
use crate::evs::com::tools::{copy, scale_sig};
use crate::evs::enc::find_tar::find_targets;
use crate::evs::enc::gaus_enc::gaus_encode;
use crate::evs::enc::rst_enc::cng_reset_enc;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{add, extract_h, sub};

/// `x * 5 / 2` in `int`, the reference's `x * HIBND_ACB_L_FAC`.
const fn hibnd(x: i32) -> usize {
    (x * 5 / 2) as usize
}

/// `encod_unvoiced_fx`: encode an unvoiced frame, `L_FRAME` samples in four subframes, with
/// the Gaussian excitation and its gain. `speech` is the input speech (`speech_at` the index of
/// the reference's `speech_fx[0]`, the history before it being read), `aw` / `aq` the weighted
/// unquantised and the quantised `A(z)` of the subframes, `res` the residual, `exc` / `bwe_exc`
/// (from `exc_at` / `bwe_exc_at`) the excitation buffers. The reference's `mem` argument is always
/// the encoder's own `LPDmem`, used through `st`.
#[allow(clippy::too_many_arguments)]
pub fn encod_unvoiced(
    st: &mut EncoderState,
    speech: &[i16],
    speech_at: usize,
    aw: &[i16],
    aq: &[i16],
    vad_flag: i16,
    res: &[i16],
    syn: &mut [i16],
    tmp_noise: &mut i16,
    exc: &mut [i16],
    exc_at: usize,
    pitch_buf: &mut [i16],
    voice_factors: &mut [i16],
    bwe_exc: &mut [i16],
    bwe_exc_at: usize,
    q_new: i16,
    shift: i16,
) {
    let mut xn = [0i16; L_SUBFR as usize];
    let mut h1 = [0i16; L_SUBFR as usize];
    let mut code = [0i16; L_SUBFR as usize];
    let mut y2 = [0i16; L_SUBFR as usize];
    let mut gain_pit: i16 = 0;
    let mut voice_fac: i16 = 0;
    let mut l_gain_code: i32 = 0;
    let mut gain_inov: i16 = 0;
    let mut norm_gain_code: i32 = 0;

    if st.opt_sc_vbr != 0
        && vad_flag == 0
        && (sub(st.last_ppp_mode, 1) == 0 || sub(st.last_nelp_mode, 1) == 0)
    {
        // SC_VBR - reset the encoder, to avoid memory not updated issue for the case when
        // UNVOICED mode is used to code inactive speech
        cng_reset_enc(st, pitch_buf, voice_factors, 1);
    }

    let mut p_aw = 0usize;
    let mut p_aq = 0usize;
    let mut pt_pitch = 0usize;

    let mut i_subfr: i16 = 0;
    while i_subfr < L_FRAME {
        let subframe = i_subfr as usize;
        let at = exc_at + subframe;

        // Find the excitation search target "xn" and compute the impulse response, h1[], of the
        // weighted synthesis filter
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
            None,
            &mut h1,
        );
        scale_sig(&mut h1, L_SUBFR, add(1, shift)); // set h1[] in Q14 with scaling for convolution
        scale_sig(&mut xn, L_SUBFR, shift); // scaling of xn[] to limit dynamic at 12 bits

        // Unvoiced subframe processing
        let core_brate = st.core_brate;
        pitch_buf[pt_pitch] = gaus_encode(
            st,
            i_subfr,
            &h1,
            &xn,
            &mut exc[exc_at..],
            &mut code,
            &mut l_gain_code,
            &mut y2,
            &mut gain_inov,
            &mut voice_fac,
            &mut gain_pit,
            q_new,
            shift,
            &mut norm_gain_code,
            core_brate,
        );
        *tmp_noise = extract_h(norm_gain_code);
        voice_factors[subframe / L_SUBFR as usize] = 0;

        interp_code_5over2(
            &exc[at..],
            &mut bwe_exc[bwe_exc_at + hibnd(i32::from(i_subfr))..],
            L_SUBFR,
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

    // SC-VBR
    st.prev_ppp_gain_pit = gain_pit;
    st.prev_tilt_code = st.lp_dmem.tilt_code;
}
