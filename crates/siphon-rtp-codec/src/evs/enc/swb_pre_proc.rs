//! TS 26.442 `lib_enc/swb_pre_proc_fx.c`: the bandwidth extension pre-processing of the encoder
//! (`wb_pre_proc_fx`, the WB part).
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    ACELP_12K65, ACELP_14K25, ACELP_15K85, ACELP_18K25, ACELP_23K85, ACELP_6K60, ACELP_8K00,
    ACELP_8K85, ALLPASSSECTIONS_STEEP, DELAY_FD_BWE_ENC_12K8_NS, L_FRAME16K, L_LOOK_12K8, L_SUBFR,
    WB_BWE, WB_TBE,
};
use crate::evs::com::swb_tbe_com::flip_spectrum_and_decimby4;
use crate::evs::com::tools::{copy_scale_sig, scale_sig};
use crate::evs::enc::state::EncoderState;
use crate::evs::macros::ns2sa_fx2;
use crate::itu::basic_ops::{abs_s, l_sub, norm_s, sub};
use crate::itu::stl2009::l_mac0;

/// `NS2SA(16000, DELAY_FD_BWE_ENC_NS + DELAY_FIR_RESAMPL_NS)`: 3.1875 ms at 16 kHz
const OLD_INPUT_DELAY: usize = 51;

/// `wb_pre_proc_fx`: the 6-8 kHz (flipped, decimated by 4) high band target `hb_speech`
/// (`L_FRAME16k / 4` samples, Q-1) of the 16 kHz input `new_inp_resamp16k` (Q-1) for WB TBE / BWE
/// and IGF, with the decimator memories, the previous high band speech and the input and TDA
/// history kept in `st`. The input is rescaled to its own headroom for the decimation and the
/// result scaled back, so the downstream coding is not affected.
pub fn wb_pre_proc(st: &mut EncoderState, new_inp_resamp16k: &[i16], hb_speech: &mut [i16]) {
    let mut old_input = [0i16; OLD_INPUT_DELAY + L_FRAME16K as usize];
    let mut highband_old_speech = [0i16; (L_LOOK_12K8 as usize + L_SUBFR as usize + 256) * 5 / 16];
    let mut temp_buf = [0i16; 320];
    let mut f_switch_from_io: i16 = 0;
    let mut temp1: i32 = 0;
    let mut temp2: i32 = 0;

    if l_sub(st.last_total_brate, i32::from(ACELP_6K60)) == 0
        || l_sub(st.last_total_brate, i32::from(ACELP_8K85)) == 0
        || l_sub(st.last_total_brate, i32::from(ACELP_12K65)) == 0
        || l_sub(st.last_total_brate, i32::from(ACELP_14K25)) == 0
        || l_sub(st.last_total_brate, i32::from(ACELP_15K85)) == 0
        || (l_sub(st.last_total_brate, i32::from(ACELP_18K25)) >= 0
            && l_sub(st.last_total_brate, i32::from(ACELP_23K85)) <= 0)
    {
        f_switch_from_io = 1;
    }

    let mut max_wb: i16 = 1;
    for &sample in &new_inp_resamp16k[..L_FRAME16K as usize] {
        max_wb = max_wb.max(abs_s(sample));
    }
    let mut q_wb_sp = norm_s(max_wb);

    copy_scale_sig(new_inp_resamp16k, &mut temp_buf, L_FRAME16K, -3);

    temp1 = l_mac0(temp1, temp_buf[0], temp_buf[0]);
    for i in 1..L_FRAME16K as usize {
        temp1 = l_mac0(temp1, temp_buf[i], temp_buf[i]);
        temp2 = l_mac0(temp2, temp_buf[i - 1], temp_buf[i]);
    }

    if temp2 < mult_32_16(temp1, 31129 /* 0.95 */) {
        q_wb_sp = sub(q_wb_sp, 3); // leave 3 bit headroom
    }

    copy_scale_sig(new_inp_resamp16k, &mut temp_buf, L_FRAME16K, q_wb_sp);
    scale_sig(&mut st.decim_state1, 2 * ALLPASSSECTIONS_STEEP + 1, q_wb_sp);
    scale_sig(&mut st.decim_state2, 2 * ALLPASSSECTIONS_STEEP + 1, q_wb_sp);
    // temp_buf, and the memory states are in Q_wb_sp

    if sub(st.extl, WB_BWE) == 0 || sub(st.extl, WB_TBE) == 0 || st.igf != 0 {
        let mut ramp_flag: i16 = 0;
        if (sub(st.last_extl, WB_TBE) != 0 && sub(st.last_extl, WB_BWE) != 0 && st.igf == 0)
            || (st.igf != 0 && f_switch_from_io != 0)
        {
            ramp_flag = 1;
        }

        if st.ppp_mode == 0 {
            // temp_buf, hb_speech and the two decimator memories are in Q_wb_sp
            flip_spectrum_and_decimby4(
                &temp_buf,
                hb_speech,
                L_FRAME16K,
                &mut st.decim_state1,
                &mut st.decim_state2,
                ramp_flag,
            );

            // rescale the hb_speech and memories back to Q-1 to keep the downstream BWE coding
            // unaffected
            scale_sig(hb_speech, L_FRAME16K / 4, -q_wb_sp);
            scale_sig(
                &mut st.decim_state1,
                2 * ALLPASSSECTIONS_STEEP + 1,
                -q_wb_sp,
            );
            scale_sig(
                &mut st.decim_state2,
                2 * ALLPASSSECTIONS_STEEP + 1,
                -q_wb_sp,
            );

            if sub(st.extl, WB_TBE) != 0 {
                // Update the previous wideband speech buffer in case of a WB_BWE frame
                let sample_delay_wb_bwe = (L_LOOK_12K8 as usize + L_SUBFR as usize) * 5 / 16;
                let quarter = L_FRAME16K as usize / 4;
                highband_old_speech[sample_delay_wb_bwe..sample_delay_wb_bwe + quarter]
                    .copy_from_slice(&hb_speech[..quarter]);
                st.old_speech_wb[..sample_delay_wb_bwe]
                    .copy_from_slice(&highband_old_speech[quarter..quarter + sample_delay_wb_bwe]);
            }
        }
    } else {
        st.decim_state1.fill(0);
        st.decim_state2.fill(0);
        let delay = (L_LOOK_12K8 as usize + L_SUBFR as usize) * 5 / 16;
        st.old_speech_wb[..delay].fill(0);
    }

    // st->old_input_wb and st->old_wtda_wb must be updated each frame, or there are often some
    // clicks during WB TBE <-> WB BWE switching
    if (sub(st.extl, WB_BWE) != 0
        || (sub(st.extl, WB_BWE) == 0 && l_sub(st.total_brate, i32::from(ACELP_8K00)) <= 0))
        && st.ppp_mode == 0
    {
        let sample_delay_wb_bwe = ns2sa_fx2(16000, DELAY_FD_BWE_ENC_12K8_NS) as usize;
        let frame = L_FRAME16K as usize;
        old_input[sample_delay_wb_bwe..sample_delay_wb_bwe + frame]
            .copy_from_slice(&new_inp_resamp16k[..frame]);
        old_input[..sample_delay_wb_bwe].copy_from_slice(&st.old_input_wb[..sample_delay_wb_bwe]);
        st.old_input_wb[..sample_delay_wb_bwe]
            .copy_from_slice(&new_inp_resamp16k[frame - sample_delay_wb_bwe..frame]);
        st.l_old_wtda_swb[..frame].copy_from_slice(&old_input[..frame]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_without_wb_extension_clears_the_decimator_and_keeps_the_input_history() {
        let mut st = Box::new(EncoderState::zeroed());
        st.extl = -1;
        st.igf = 0;
        st.decim_state1 = [5; 7];
        st.old_speech_wb = [7; 55];
        let input: Vec<i16> = (0..320).map(|n| (n * 3) as i16).collect();
        let mut hb = [0i16; 80];
        wb_pre_proc(&mut st, &input, &mut hb);
        assert_eq!(st.decim_state1, [0; 7]);
        assert_eq!(st.old_speech_wb, [0; 55]);
        // the last 36 input samples (2.25 ms) are kept and the frame feeds the TDA history
        assert_eq!(&st.old_input_wb[..], &input[320 - 36..]);
        assert_eq!(&st.l_old_wtda_swb[36..320], &input[..320 - 36]);
    }

    #[test]
    fn a_wb_tbe_frame_decimates_the_high_band_into_the_output() {
        let mut st = Box::new(EncoderState::zeroed());
        st.extl = WB_TBE;
        st.last_extl = WB_TBE;
        let input: Vec<i16> = (0..320)
            .map(|n| if n % 2 == 0 { 1000 } else { -1000 })
            .collect();
        let mut hb = [0i16; 80];
        wb_pre_proc(&mut st, &input, &mut hb);
        assert!(hb.iter().any(|&v| v != 0));
    }
}
