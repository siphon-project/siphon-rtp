//! TS 26.442 `lib_enc/rst_enc_fx.c`: reset of the encoder's static variables after a CNG frame.

use crate::evs::cnst::{L_FRAME, L_SUBFR, L_SUBFR16K, M, NB_SUBFR, NB_SUBFR16K, UNVOICED_CLAS};
use crate::evs::com::tools::{copy, set16};
use crate::evs::enc::gp_clip::init_gp_clip;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::UVWB_AVE_FX;
use crate::itu::basic_ops::sub;

/// `CNG_reset_enc_fx`: reset the gain-of-pitch clipping, the LSF prediction memories, the ACELP
/// memories (`mem` is always the encoder's own `LPDmem`, which is what is reset here), the
/// dispersion memory, the FEC class and the bass post-filter after a CNG frame, and fill
/// `pitch_buf` / `voice_factors` with the values of an unvoiced frame. `vbr_cng_reset_flag == 1`
/// also clears the synthesis memory.
pub fn cng_reset_enc(
    st: &mut EncoderState,
    pitch_buf: &mut [i16],
    voice_factors: &mut [i16],
    vbr_cng_reset_flag: i16,
) {
    init_gp_clip(&mut st.clip_var);
    copy(&UVWB_AVE_FX, &mut st.mem_ar, M);
    set16(&mut st.mem_ma, 0, M);
    st.lp_dmem.mem_w0 = 0;
    st.lp_dmem.tilt_code = 0;
    st.lp_dmem.gc_threshold = 0;
    if sub(vbr_cng_reset_flag, 1) == 0 {
        set16(&mut st.lp_dmem.mem_syn, 0, M);
    }
    set16(&mut st.dm.prev_gain_pit, 0, 6);
    st.dm.prev_gain_code = 0;
    st.dm.prev_state = 0;

    // last good received frame for FEC in ACELP
    st.clas = UNVOICED_CLAS;

    // reset the pitch buffer in case of FRAME_NO_DATA or SID frames
    if sub(st.l_frame, L_FRAME) == 0 {
        set16(pitch_buf, L_SUBFR, NB_SUBFR);
    } else {
        // L_frame == L_FRAME16k
        set16(pitch_buf, L_SUBFR16K, NB_SUBFR16K);
    }

    set16(voice_factors, 1, NB_SUBFR16K);

    // deactivate bass post-filter
    st.bpf_off = 1;

    // Reset active frame counter
    st.act_cnt2 = 0;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirty() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.clip_var = [9; 6];
        st.mem_ar = [7; 16];
        st.mem_ma = [7; 16];
        st.lp_dmem.mem_w0 = 5;
        st.lp_dmem.tilt_code = 5;
        st.lp_dmem.gc_threshold = 5;
        st.lp_dmem.mem_syn = [3; 16];
        st.dm.prev_gain_pit = [4; 6];
        st.dm.prev_gain_code = 4;
        st.dm.prev_state = 4;
        st.clas = 3;
        st.bpf_off = 0;
        st.act_cnt2 = 8;
        st
    }

    #[test]
    fn resets_the_memories_to_the_unvoiced_state() {
        let mut st = dirty();
        st.l_frame = L_FRAME;
        let (mut pitch_buf, mut voice_factors) = ([9i16; 5], [9i16; 5]);
        cng_reset_enc(&mut st, &mut pitch_buf, &mut voice_factors, 0);
        assert_eq!(st.clip_var, [307, 9830, 0, 0, 0, 13107]);
        assert_eq!(st.mem_ar, UVWB_AVE_FX);
        assert_eq!(st.mem_ma, [0; 16]);
        assert_eq!((st.lp_dmem.mem_w0, st.lp_dmem.tilt_code), (0, 0));
        assert_eq!(st.lp_dmem.gc_threshold, 0);
        // the synthesis memory only goes with the VBR flag
        assert_eq!(st.lp_dmem.mem_syn, [3; 16]);
        assert_eq!(st.dm.prev_gain_pit, [0; 6]);
        assert_eq!((st.dm.prev_gain_code, st.dm.prev_state), (0, 0));
        assert_eq!(st.clas, UNVOICED_CLAS);
        assert_eq!(pitch_buf, [64, 64, 64, 64, 9]);
        assert_eq!(voice_factors, [1; 5]);
        assert_eq!((st.bpf_off, st.act_cnt2), (1, 0));
    }

    #[test]
    fn the_vbr_flag_clears_the_synthesis_memory_and_16k_frames_use_five_subframes() {
        let mut st = dirty();
        st.l_frame = crate::evs::cnst::L_FRAME16K;
        let (mut pitch_buf, mut voice_factors) = ([9i16; 5], [9i16; 5]);
        cng_reset_enc(&mut st, &mut pitch_buf, &mut voice_factors, 1);
        assert_eq!(st.lp_dmem.mem_syn, [0; 16]);
        assert_eq!(pitch_buf, [80; 5]);
    }
}
