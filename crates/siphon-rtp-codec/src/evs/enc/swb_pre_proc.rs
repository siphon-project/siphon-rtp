//! TS 26.442 `lib_enc/swb_pre_proc_fx.c`: the bandwidth extension pre-processing of the encoder
//! (`wb_pre_proc_fx`, the WB part, and `swb_pre_proc_fx`, the SWB / FB part).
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
    ACELP_8K85, ACELP_CORE, ALLPASSSECTIONS_STEEP, CLDFB_NO_COL_MAX, DELAY_FD_BWE_ENC_12K8_NS,
    DELAY_FIR_RESAMPL_NS, FB, FB_BWE, FB_BWE_HIGHRATE, FB_TBE, L_FRAME, L_FRAME16K, L_FRAME32K,
    L_FRAME48K, L_LOOK_12K8, L_LOOK_16K, L_SUBFR, L_SUBFR16K, MODE1, SWB, SWB_BWE,
    SWB_BWE_HIGHRATE, SWB_TBE, WB_BWE, WB_TBE,
};
use crate::evs::com::cldfb::{cldfb_synthesis_filtering, CLDFB_ROW};
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::modif_fs::{decimate_2_over_3_allpass, decimate_allpass_steep};
use crate::evs::com::swb_tbe_com::flip_spectrum_and_decimby4;
use crate::evs::com::tools::{copy_scale_sig, scale_sig, set16};
use crate::evs::dec::state::CldfbScaleFactor;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::subband_fft::CldfbSlots;
use crate::evs::macros::{ns2sa, ns2sa_fx2};
use crate::evs::rom::{
    ALLPASS_POLES_3_OV_2, DECIMATE_3_OV_2_LOWPASS_DEN, DECIMATE_3_OV_2_LOWPASS_NUM,
};
use crate::itu::basic_ops::{
    abs_s, add, extract_l, l_mult, l_negate, l_shl, l_shr, l_sub, mult_r, negate, norm_l, norm_s,
    shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, mac_r};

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

/// `swb_pre_proc_fx`: the SHB target of the SWB TBE / BWE coding: the input at 32 kHz
/// (`new_swb_speech`; 48 kHz inputs are resampled to 32 kHz) and the 6 to 14 kHz (or 7.5 to
/// 15.5 kHz) high-band target `shb_speech` (`L_FRAME16k` samples at 16 kHz, Q0) synthesised from
/// the flipped CLDFB bands of the frame, or, for the other cores, by decimating the flipped input.
/// `q_shb_spch` receives the Q of `shb_speech`. The history of the 32 kHz input and the TDA, the
/// past SHB speech, the CLDFB synthesis state and the high-band energy tracker live in `st`.
///
/// The reference dereferences `st->cldfbSyn_Fx` unconditionally; a state without one (never
/// produced by the encoder's initialisation of an SWB or FB configuration) is left untouched.
pub fn swb_pre_proc(
    st: &mut EncoderState,
    input: &[i16],
    new_swb_speech: &mut [i16],
    shb_speech: &mut [i16],
    q_shb_spch: &mut i16,
    real_buffer: &CldfbSlots,
    imag_buffer: &CldfbSlots,
    cldfb_scale: &CldfbScaleFactor,
) {
    const OLD_INPUT_LENGTH: usize = 153 + L_FRAME48K as usize;
    let mut old_input = [0i16; OLD_INPUT_LENGTH];
    let mut spch_tmp = [0i16; L_FRAME32K as usize];
    let mut real_flipped = [[0i32; CLDFB_ROW]; CLDFB_NO_COL_MAX as usize];
    let mut imag_flipped = [[0i32; CLDFB_ROW]; CLDFB_NO_COL_MAX as usize];
    if st.cldfb_syn_fx.is_none() {
        return;
    }

    set16(
        &mut old_input,
        0,
        ns2sa_fx2(48000, DELAY_FD_BWE_ENC_12K8_NS + DELAY_FIR_RESAMPL_NS) + L_FRAME48K,
    );

    if l_sub(st.input_fs, 32000) == 0 {
        let frame = L_FRAME32K as usize;
        new_swb_speech[..frame].copy_from_slice(&input[..frame]); // Q0
        if sub(st.last_extl, SWB_BWE) != 0
            && sub(st.last_extl, FB_BWE) != 0
            && sub(st.extl, SWB_BWE_HIGHRATE) != 0
        {
            let sample_delay_swb_bwe =
                ns2sa_fx2(32000, DELAY_FD_BWE_ENC_12K8_NS + DELAY_FIR_RESAMPL_NS) as usize;
            old_input[sample_delay_swb_bwe..sample_delay_swb_bwe + frame]
                .copy_from_slice(&st.old_fdbwe_speech[..frame]);
            old_input[..sample_delay_swb_bwe].fill(0);
            st.old_input[..sample_delay_swb_bwe]
                .copy_from_slice(&st.old_fdbwe_speech[frame - sample_delay_swb_bwe..frame]);
            if sub(st.extl, WB_BWE) != 0 {
                st.l_old_wtda_swb[..frame].copy_from_slice(&old_input[..frame]);
            }
        }
        if sub(st.extl, SWB_BWE) != 0 && sub(st.extl, FB_BWE) != 0 {
            st.old_fdbwe_speech[..frame].copy_from_slice(&input[..frame]);
        }
    } else {
        // 48 kHz: the processing needs a review of the FD2 memory handling and Q factors
        if sub(st.codec_mode, MODE1) == 0 {
            if sub(st.extl, SWB_BWE) != 0
                && sub(st.extl, FB_BWE) != 0
                && sub(st.core, ACELP_CORE) == 0
            {
                // the resampling is moved out of the TDBWE path: new_swb_speech is not needed
                // for TDBWE
                st.old_fdbwe_speech[..L_FRAME48K as usize]
                    .copy_from_slice(&input[..L_FRAME48K as usize]);
            } else {
                if sub(st.last_extl, SWB_BWE) != 0 && sub(st.last_extl, FB_BWE) != 0 {
                    // resample 48 kHz to 32 kHz
                    let (inner_frame, inner_fs): (usize, i32);
                    if sub(st.last_bwidth, FB) == 0 {
                        inner_frame = L_FRAME48K as usize;
                        inner_fs = 48000;
                        new_swb_speech[..L_FRAME48K as usize]
                            .copy_from_slice(&st.old_fdbwe_speech[..L_FRAME48K as usize]);
                    } else {
                        inner_frame = L_FRAME32K as usize;
                        inner_fs = 32000;
                        decimate_2_over_3_allpass(
                            &st.old_fdbwe_speech,
                            L_FRAME48K,
                            new_swb_speech,
                            &mut st.dec_2_over_3_mem,
                            &ALLPASS_POLES_3_OV_2,
                            &DECIMATE_3_OV_2_LOWPASS_NUM,
                            &DECIMATE_3_OV_2_LOWPASS_DEN,
                            &mut st.dec_2_over_3_mem_lp,
                        );
                    }
                    let sample_delay_swb_bwe =
                        ns2sa_fx2(inner_fs, DELAY_FD_BWE_ENC_12K8_NS + DELAY_FIR_RESAMPL_NS)
                            as usize;
                    old_input[sample_delay_swb_bwe..sample_delay_swb_bwe + inner_frame]
                        .copy_from_slice(&new_swb_speech[..inner_frame]);
                    old_input[..sample_delay_swb_bwe].fill(0);
                    st.old_input[..sample_delay_swb_bwe].copy_from_slice(
                        &new_swb_speech[inner_frame - sample_delay_swb_bwe..inner_frame],
                    );
                    st.l_old_wtda_swb[..inner_frame].copy_from_slice(&old_input[..inner_frame]);
                    st.q_old_wtda = 0;
                }
                // resample 48 kHz to 32 kHz
                swb_pre_proc_resample_48k(st, input, new_swb_speech);
            }
        } else {
            // resample 48 kHz to 32 kHz
            swb_pre_proc_resample_48k(st, input, new_swb_speech);
        }
    }

    if (sub(st.core, ACELP_CORE) == 0
        && sub(st.extl, SWB_BWE_HIGHRATE) != 0
        && sub(st.extl, FB_BWE_HIGHRATE) != 0)
        || ((l_sub(st.total_brate, 9600) == 0 || st.rf_mode != 0) && sub(st.bwidth, SWB) == 0)
    {
        swb_pre_proc_flip_bands(
            st.l_frame,
            real_buffer,
            imag_buffer,
            &mut real_flipped,
            &mut imag_flipped,
        );

        // the high-band energy for the gain shape control in case of bandwidth switching
        let mut cldfb_hb_ener: i32 = 0;
        for n_b in 0..10 {
            for ts in 0..CLDFB_NO_COL_MAX as usize {
                let shift = 31 - (15 + cldfb_scale.hb_scale) + 1;
                let real_q_neg1 = extract_l(l_shr(real_flipped[ts][n_b], shift));
                let imag_q_neg1 = extract_l(l_shr(imag_flipped[ts][n_b], shift)); // Q(-1), headroom needed
                cldfb_hb_ener = l_mac0(cldfb_hb_ener, real_q_neg1, real_q_neg1);
                cldfb_hb_ener = l_mac0(cldfb_hb_ener, imag_q_neg1, imag_q_neg1);
                // Q(-2)
            }
        }
        let exp = norm_l(cldfb_hb_ener);
        cldfb_hb_ener = l_shl(cldfb_hb_ener, exp); // CldfbHB_fl * 2^exp
        let mut cldfbtemp1 = log2_norm_lc(cldfb_hb_ener);
        // 2^15 * log2(CldfbHB_ener / 2^30) = 2^15 * (log2(CldfbHB_fl) + exp - 2 - 30)
        cldfbtemp1 = add(shr(cldfbtemp1, 6), shl(sub(30, sub(exp, 2)), 9)); // Q9
        cldfb_hb_ener = l_mult(sub(cldfbtemp1, 1741), 3495); // 3.401 in Q9; Q19 + 9 + 1 = Q29
        st.cldfb_hblt = mac_r(cldfb_hb_ener, 29491, st.cldfb_hblt); // 0.9 in Q15; Q13

        if let Some(bank) = st.cldfb_syn_fx.as_deref_mut() {
            cldfb_synthesis_filtering(
                bank,
                &real_flipped,
                &imag_flipped,
                cldfb_scale,
                shb_speech,
                0,
                CLDFB_NO_COL_MAX,
            );
        }
        *q_shb_spch = 0; // shb_speech: Q0

        if sub(st.extl, WB_TBE) != 0 && sub(st.extl, SWB_TBE) != 0 && sub(st.extl, FB_TBE) != 0 {
            // update the previous superwideband speech buffer in case of an SWB_BWE frame (the
            // SWB TBE does it itself)
            let delay = (L_LOOK_16K + L_SUBFR16K) as usize;
            let frame = L_FRAME16K as usize;
            st.old_speech_shb[..delay].copy_from_slice(&shb_speech[frame - delay..frame]);
        }
    } else {
        if sub(st.bwidth, FB) == 0 || sub(st.core, ACELP_CORE) == 0 {
            set16(&mut st.old_speech_shb, 0, L_LOOK_16K + L_SUBFR16K);
            // shb_speech for FB / SWB BWE_HIGHRATE is not used at 64 kbit/s
            set16(shb_speech, 0, L_FRAME16K);
        } else {
            // flip the spectrum
            spch_tmp.copy_from_slice(&new_swb_speech[..L_FRAME32K as usize]);
            for i in (0..L_FRAME32K as usize).step_by(2) {
                spch_tmp[i] = negate(spch_tmp[i]);
            }
            decimate_allpass_steep(
                &spch_tmp,
                &mut st.state_ana_filt_shb,
                L_FRAME32K,
                shb_speech,
            );
            let delay = (L_LOOK_16K + L_SUBFR16K) as usize;
            let frame = L_FRAME16K as usize;
            st.old_speech_shb[..delay].copy_from_slice(&shb_speech[frame - delay..frame]);
        }

        // reset the CLDFB synthesis buffer
        if let Some(bank) = st.cldfb_syn_fx.as_deref_mut() {
            let length = (i32::from(bank.p_filter_length)
                + i32::from(bank.no_channels) * i32::from(bank.no_col))
                as usize;
            let length = length.min(bank.filter_states.len());
            bank.filter_states[..length].fill(0);
        }
    }
    if st.last_extl == -1 {
        let delay = ns2sa(st.input_fs, DELAY_FIR_RESAMPL_NS) as usize;
        for i in 0..delay {
            shb_speech[i] = mult_r(mult_r(i as i16, 983), shb_speech[2 * delay - 1 - i]);
        }
    }
}

/// The 48 kHz to 32 kHz resampling of `swb_pre_proc_fx` (identity for an FB frame).
fn swb_pre_proc_resample_48k(st: &mut EncoderState, input: &[i16], new_swb_speech: &mut [i16]) {
    if sub(st.bwidth, FB) == 0 {
        new_swb_speech[..L_FRAME48K as usize].copy_from_slice(&input[..L_FRAME48K as usize]);
    } else {
        decimate_2_over_3_allpass(
            input,
            L_FRAME48K,
            new_swb_speech,
            &mut st.dec_2_over_3_mem,
            &ALLPASS_POLES_3_OV_2,
            &DECIMATE_3_OV_2_LOWPASS_NUM,
            &DECIMATE_3_OV_2_LOWPASS_DEN,
            &mut st.dec_2_over_3_mem_lp,
        );
    }
}

/// The 20 CLDFB bands the SHB target is synthesised from, flipped (reversed in frequency, with
/// the sign alternation of the spectral inversion): bands 34 down to 15 of a 12.8 kHz core frame,
/// 39 down to 20 of a 16 kHz one.
fn swb_pre_proc_flip_bands(
    l_frame: i16,
    real_buffer: &CldfbSlots,
    imag_buffer: &CldfbSlots,
    real_flipped: &mut [[i32; CLDFB_ROW]],
    imag_flipped: &mut [[i32; CLDFB_ROW]],
) {
    if sub(l_frame, L_FRAME) == 0 {
        let (start_b, end_b) = (34usize, 14usize);
        for ts in 0..CLDFB_NO_COL_MAX as usize {
            let mut u_b = 0usize;
            for n_b in ((end_b + 1)..=start_b).rev() {
                real_flipped[ts][u_b] = real_buffer[ts][n_b];
                if (ts & 1) != 0 {
                    real_flipped[ts][u_b] = l_negate(real_flipped[ts][u_b]);
                }
                imag_flipped[ts][u_b] = imag_buffer[ts][n_b];
                if (ts & 1) == 0 {
                    imag_flipped[ts][u_b] = l_negate(imag_flipped[ts][u_b]);
                }
                u_b += 1;
            }
        }
    } else {
        let (start_b, end_b) = (39usize, 19usize);
        for ts in 0..CLDFB_NO_COL_MAX as usize {
            let mut u_b = 0usize;
            for n_b in ((end_b + 1)..=start_b).rev() {
                real_flipped[ts][u_b] = l_negate(real_buffer[ts][n_b]);
                imag_flipped[ts][u_b] = imag_buffer[ts][n_b];
                u_b += 1;
            }
        }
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
