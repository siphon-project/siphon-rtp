//! TS 26.442 `lib_enc/core_enc_updt.c`: the core's end-of-frame buffer updates
//! (`core_encode_update`).
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

use crate::evs::cnst::{
    ACELP_CORE, AMR_WB_CORE, FD_CNG, FRAME_NO_DATA, L_SUBFR, M, MODE2, SID_2K40,
};
use crate::evs::com::tools::{copy, set16};
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::GEWB_AVE_FX;
use crate::itu::basic_ops::{add, l_sub, shr};

/// `core_encode_update`: shift the speech, weighted speech, LTP and synthesis buffers by one frame
/// and keep the core of the frame as the last one.
pub fn core_encode_update(st: &mut EncoderState) {
    let frame = st.l_frame as usize;

    // Update Input Signal Buffers
    let n = add(st.encoder_past_samples_enc, st.encoder_lookahead_enc);
    st.buf_speech_enc.copy_within(frame..frame + n as usize, 0);
    st.buf_speech_enc_pe
        .copy_within(frame..frame + n as usize, 0);

    if st.tcxonly == 0 {
        let n = add(st.l_frame, shr(st.l_frame, 2)) as usize;
        st.buf_wspeech_enc.copy_within(frame..frame + n, 0);
    }

    if st.core == ACELP_CORE
        || l_sub(st.core_brate, i32::from(SID_2K40)) == 0
        || l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) == 0
        || st.core == AMR_WB_CORE
    {
        // Copy(buf_speech_enc + L_frame, buf_speech_ltp + L_frame, L_frame): distinct buffers
        let (source, target) = (&st.buf_speech_enc, &mut st.buf_speech_ltp);
        target[frame..2 * frame].copy_from_slice(&source[frame..2 * frame]);
    }

    let n = add(st.encoder_past_samples_enc, st.encoder_lookahead_enc) as usize;
    st.buf_speech_ltp.copy_within(frame..frame + n, 0);
    let n = add(st.l_frame, L_SUBFR) as usize;
    st.buf_synth.copy_within(frame..frame + n, 0);

    // Update previous mode
    st.last_core = st.core; // not in float -> remove?

    if (l_sub(st.core_brate, i32::from(SID_2K40)) <= 0 && st.cng_type == FD_CNG)
        || (st.tcxonly != 0 && st.codec_mode == MODE2)
    {
        // reset LP memories
        set16(&mut st.mem_ma, 0, M);
        copy(&GEWB_AVE_FX, &mut st.mem_ar, M);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_buffers_move_down_by_one_frame_and_the_core_is_kept() {
        let mut st = Box::new(EncoderState::zeroed());
        st.l_frame = 256;
        st.core = AMR_WB_CORE;
        st.core_brate = 12650;
        st.encoder_past_samples_enc = 144;
        st.encoder_lookahead_enc = 112;
        for (i, value) in st.buf_speech_enc.iter_mut().enumerate() {
            *value = i as i16;
        }
        for (i, value) in st.buf_synth.iter_mut().enumerate() {
            *value = 2 * i as i16;
        }
        core_encode_update(&mut st);
        assert_eq!(st.buf_speech_enc[0], 256);
        assert_eq!(st.buf_speech_enc[255], 511);
        // the frame just coded becomes the LTP history (from the already shifted speech buffer)
        assert_eq!(st.buf_speech_ltp[256], 256);
        assert_eq!(st.buf_speech_ltp[0], 256);
        assert_eq!(st.buf_synth[0], 512);
        assert_eq!(st.last_core, AMR_WB_CORE);
    }

    #[test]
    fn a_comfort_noise_frame_in_frequency_domain_resets_the_lpc_memories() {
        let mut st = Box::new(EncoderState::zeroed());
        st.l_frame = 256;
        st.core_brate = i32::from(SID_2K40);
        st.cng_type = FD_CNG;
        st.mem_ma = [3; 16];
        core_encode_update(&mut st);
        assert_eq!(st.mem_ma, [0; 16]);
        assert_eq!(st.mem_ar, GEWB_AVE_FX);
    }

    #[test]
    fn an_active_frame_keeps_the_lpc_memories() {
        let mut st = Box::new(EncoderState::zeroed());
        st.l_frame = 256;
        st.core_brate = 12650;
        st.mem_ma = [3; 16];
        core_encode_update(&mut st);
        assert_eq!(st.mem_ma, [3; 16]);
    }
}
