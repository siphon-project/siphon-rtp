//! TS 26.442 `lib_enc/hq_core_enc_fx.c`: the HQ core encoder (TS 26.445 §5.3.4): the transform of the
//! frame, the core switching preparation, the signalling bits, and the transform-domain coding.
//!
//! The HQ high rate coder (`hq_hr_enc_fx`) is not ported: [`hq_core_enc`] refuses a frame that
//! selects it with [`CodecError::Unsupported`] before it touches the state.
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::evs::cnst::{
    ACELP_48K_BITS, ACELP_CORE, ALDO_WINDOW, AMR_WB_CORE, HQ_CORE, IND_HQ_VOICING_FLAG, IND_UNUSED,
    LOW_RATE_HQ_CORE, L_FRAME32K, L_FRAME48K, MINIMUM_RATE_TO_ENCODE_VOICING_FLAG,
    NORM_MDCT_FACTOR, NUM_TIME_SWITCHING_BLOCKS,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::math_op::i_mult2;
use crate::evs::com::tools::{copy, set32};
use crate::evs::com::trans_direct::direct_transform;
use crate::evs::com::wtda::wtda;
use crate::evs::enc::core_switching_enc::core_switching_hq_prepare_enc;
use crate::evs::enc::detect_transient::detect_transient;
use crate::evs::enc::hq_lr_enc::hq_lr_enc;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{HQ_NOMINAL_SCALING, INNER_FRAME_TBL};
use crate::itu::basic_ops::{add, extract_l, l_shr, mult_r, shr, sub};
use crate::itu::stl2009::mpy_32_16_ss;
use crate::CodecError;

/// `hq_core_enc_fx`: encode the frame `audio` (`input_frame_orig` samples, Q0) with the HQ core of
/// `hq_core_type`; `voicing_flag` tells whether the frame is voiced, for the extra bits that help
/// frame error concealment.
///
/// # Errors
/// [`CodecError::Unsupported`] when `hq_core_type` is not [`LOW_RATE_HQ_CORE`]: the HQ high rate
/// coder `hq_hr_enc_fx` (and its harmonic and peak coders) is not ported yet. The check is made
/// before the state is touched.
pub fn hq_core_enc(
    st: &mut EncoderState,
    audio: &[i16],
    input_frame_orig: i16,
    hq_core_type: i16,
    voicing_flag: i16,
) -> Result<(), CodecError> {
    if sub(hq_core_type, LOW_RATE_HQ_CORE) != 0 {
        return Err(CodecError::Unsupported(
            "hq_core_enc_fx for the HQ high rate core needs hq_hr_enc_fx, which is not ported yet",
        ));
    }

    let mut wtda_audio = [0i32; 2 * L_FRAME48K as usize];
    let mut t_audio = [0i32; L_FRAME48K as usize]; // Q12
    let mut q_audio: i16 = 0;
    let mut two_frames_buffer = [0i16; 2 * L_FRAME48K as usize];

    set32(&mut t_audio, 0, L_FRAME48K);
    st.nb_acelp_frames = 0;

    // set input_frame length
    let input_frame = input_frame_orig;
    let frame = input_frame.max(0) as usize;

    st.tcx_cfg.tcx_last_overlap_mode = st.tcx_cfg.tcx_curr_overlap_mode;
    st.tcx_cfg.tcx_curr_overlap_mode = ALDO_WINDOW;

    // Preprocessing in the first HQ frame after ACELP frame
    // Find the number of bits for PVQ coding
    // Write signalling information

    // num_bits = (short)(st->total_brate / 50);
    let (l_tmp, _lsb) = mpy_32_16_ss(st.total_brate, 5243); // 5243 is 1/50 in Q18. (0+18-15=3)
    let mut num_bits = extract_l(l_shr(l_tmp, 3)); // Q0
    let mut extra_unused: i16 = 0;

    // Detect signal transition
    let is_transient = detect_transient(audio, input_frame, HQ_CORE, 0, st);

    // Windowing and time-domain aliasing
    // DCT transform
    let old = st.old_input_signal;
    copy(
        &st.input_buff[old..old + frame],
        &mut two_frames_buffer,
        input_frame,
    );
    copy(audio, &mut two_frames_buffer[frame..], input_frame);

    let mut q_old_wtda: i16 = 0;
    let (left_mode, right_mode) = (
        st.tcx_cfg.tcx_last_overlap_mode,
        st.tcx_cfg.tcx_curr_overlap_mode,
    );
    wtda(
        &mut two_frames_buffer,
        frame,
        &mut q_audio,
        &mut wtda_audio,
        None,
        &mut q_old_wtda,
        left_mode,
        right_mode,
        input_frame,
    );

    if st.last_core == ACELP_CORE || sub(st.last_core, AMR_WB_CORE) == 0 {
        // Preprocessing in the first HQ frame after ACELP frame
        core_switching_hq_prepare_enc(
            st,
            &mut num_bits,
            input_frame,
            &mut wtda_audio,
            &two_frames_buffer,
            frame,
        );

        // During ACELP->HQ core switching, limit the HQ core bitrate to 48kbps
        if sub(num_bits, ACELP_48K_BITS) > 0 {
            extra_unused = sub(num_bits, ACELP_48K_BITS);
            num_bits = ACELP_48K_BITS;
        }
    }

    // subtract signalling bits
    num_bits = sub(num_bits, st.nb_bits_tot);

    direct_transform(
        &wtda_audio,
        &mut t_audio,
        is_transient,
        input_frame,
        &mut q_audio,
    );

    // scale coefficients to their nominal level (8kHz)
    if sub(input_frame, NORM_MDCT_FACTOR) != 0 {
        if sub(input_frame, L_FRAME32K) == 0 {
            q_audio = add(q_audio, 1); // Divide by 2
        } else {
            let tmp = mult_r(input_frame, 410 / 2); // 1/8000 in Q15
            let ener_match =
                HQ_NOMINAL_SCALING[(tmp.max(0) as usize).min(HQ_NOMINAL_SCALING.len() - 1)];
            for value in &mut t_audio[..frame] {
                // t_audio_q[i] *= ener_match;
                *value = mpy_32_16_ss(*value, ener_match).0; // Q12
            }
        }
    }

    // limit encoded band-width according to the command-line OR BWD limitation
    let inner_frame = INNER_FRAME_TBL[(st.bwidth & 3) as usize];

    if sub(input_frame, inner_frame) > 0 {
        if sub(is_transient, 1) == 0 {
            for i in 1..NUM_TIME_SWITCHING_BLOCKS {
                let tmp = shr(inner_frame, 2);
                let src = i_mult2(i, shr(input_frame, 2)) as usize;
                let dst = i_mult2(i, tmp) as usize;
                t_audio.copy_within(src..src + tmp as usize, dst);
            }
        }

        set32(
            &mut t_audio[inner_frame as usize..],
            0,
            sub(input_frame, inner_frame),
        );
    }

    // Classify whether to put extra bits for FER mitigation
    if sub(st.last_core, HQ_CORE) == 0 && st.core_brate > MINIMUM_RATE_TO_ENCODE_VOICING_FLAG {
        if voicing_flag > 0 {
            push_indice(st, IND_HQ_VOICING_FLAG, 1, 1);
            num_bits = sub(num_bits, 1);
        } else {
            push_indice(st, IND_HQ_VOICING_FLAG, 0, 1);
            num_bits = sub(num_bits, 1);
        }
    }

    // Transform-domain encoding (HQ low rate encoder)
    for value in &mut t_audio[..inner_frame as usize] {
        *value = l_shr(*value, sub(q_audio, 12)); // Q12
    }
    hq_lr_enc(st, &mut t_audio, inner_frame, &mut num_bits, is_transient)?;

    // write all unused bits to the bitstream
    num_bits = add(num_bits, extra_unused);

    while num_bits >= 16 {
        push_indice(st, IND_UNUSED, 0, 16);
        num_bits = sub(num_bits, 16);
    }

    if num_bits != 0 {
        push_indice(st, IND_UNUSED, 0, num_bits);
    }
    Ok(())
}
