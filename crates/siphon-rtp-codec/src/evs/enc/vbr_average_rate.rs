//! TS 26.442 `lib_enc/vbr_average_rate_fx.c`: the average rate control of the SC-VBR mode
//! (`update_average_rate_fx`).
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::VBR_ADR_MAX_TARGET_X10_Q1;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{add, div_s, extract_h, l_add, l_shl, l_sub, norm_s, shl, sub};
use crate::itu::stl2009::l_mult0;

/// `RATEWIN`: length of the rate control window, 600 active speech frames (roughly 12 s of active
/// speech).
const RATEWIN: i16 = 600;

/// `update_average_rate_fx`: after every `RATEWIN` active frames compare the average rate with the
/// target and tighten or relax the rate control (SNR threshold, QQF mode, bump-up thresholds, last
/// resort, Q to F bouncing), then add the rate of this frame to the running sum.
pub fn update_average_rate(st: &mut EncoderState) {
    // goes into rate control only the numactive == RATEWIN, so rate control is triggered after
    // each RATEWIN active frames
    if sub(st.numactive, RATEWIN) == 0 {
        // after 1000 blocks of RATEWIN frames the way the average rate is controlled changes to
        // global_avr_rate = 0.99 * global_avr_rate + 0.01 * sum_of_rates, which avoids variables
        // growing indefinitely while providing a good long term average rate
        if l_sub(i32::from(st.frame_cnt_ratewin), 1000) < 0 {
            st.frame_cnt_ratewin = add(st.frame_cnt_ratewin, 1);

            let exp = norm_s(st.frame_cnt_ratewin);
            let tmp = shl(st.frame_cnt_ratewin, exp);
            let recip = div_s(16384, tmp);
            let qrecip = 15 - (exp - 14);

            if l_sub(i32::from(st.frame_cnt_ratewin), 1) > 0 {
                let tmp = div_s(sub(st.frame_cnt_ratewin, 1), st.frame_cnt_ratewin); // Q15
                let l_tmp1 = mult_32_16(st.global_avr_rate, tmp); // Q13*Q15 = Q13

                // Q13*Qrecip = 13+Qrecip+1-16 = Qrecip-2
                let l_tmp2 = mult_32_16(st.sum_of_rates, recip);

                st.global_avr_rate = l_add(l_tmp1, l_shl(l_tmp2, 13 - (qrecip - 2)));
            // Q13
            } else {
                st.global_avr_rate = st.sum_of_rates; // handle the first frame
            }
        } else {
            // global_avr_rate = 0.01 * sum_of_rates + 0.99 * global_avr_rate
            st.global_avr_rate = l_add(
                mult_32_16(st.sum_of_rates, 328),
                mult_32_16(st.global_avr_rate, 32441),
            ); // Q13
        }

        if st.sum_of_rates == 0 {
            // sum_of_rates = RATEWIN * VBR_ADR_MAX_TARGET * 10
            st.sum_of_rates = l_shl(l_mult0(RATEWIN, VBR_ADR_MAX_TARGET_X10_Q1), 12);
            // Q13
        }

        // target = VBR_ADR_MAX_TARGET * 10 * RATEWIN
        let target = l_shl(l_mult0(VBR_ADR_MAX_TARGET_X10_Q1, RATEWIN), 12); // Q13

        // Action is taken to reduce the average rate. Only initiated if the global rate > target
        if l_sub(target, st.global_avr_rate) < 0 {
            // Currently in QFF mode. The bump-up thresholds are slightly relaxed for noisy speech.
            if sub(st.snr_thld, 17152) < 0 {
                // Increase the threshold so the bump-up procedure is done using the noisy
                // thresholds; 3.5 steps to quickly ramp up the rate control
                st.snr_thld = add(st.snr_thld, 896); // Q8
            } else if st.mode_qqf == 0 && l_sub(st.sum_of_rates, target) > 0 {
                // SNR_THLD is at the maximum allowed, the global average is still higher and the
                // last RATEWIN frames average above the target: switch to QQF mode
                st.mode_qqf = 1;
            } else if l_sub(st.sum_of_rates, target) > 0 {
                // Actions (1) and (2) are not sufficient: relaxed bump ups are used
                st.rate_control = 1;
                // Keep a higher threshold to avoid short term rate increases over the target
                if l_sub(st.global_avr_rate, l_add(target, 3_440_640)) > 0 {
                    st.last_resort = 1; // last resort rate control (a larger window)
                } else {
                    st.last_resort = 0;
                }
            } else if l_sub(st.sum_of_rates, target) < 0 {
                // The last RATEWIN frames are controlled: disable the most aggressive mechanisms
                // but keep QQF mode as the global rate is not under the target
                st.last_resort = 0;
                st.mode_qqf = 1;
                st.rate_control = 0;
            }
        } else {
            // fall back to less and less aggressive rate control once the global rate is under
            // control
            st.last_resort = 0;

            if sub(st.rate_control, 1) == 0 {
                st.rate_control = 0;
            } else if sub(st.mode_qqf, 1) == 0 {
                // rate control is not active and the global rate is below the target: QFF mode
                st.mode_qqf = 0;
            } else if sub(st.snr_thld, 15360) >= 0 {
                st.snr_thld = sub(st.snr_thld, 384); // Q8
            } else {
                st.snr_thld = 15360;
            }
        }

        // In QFF mode and the global rate is less than target rate - 0.2 kbps: some Q frames can
        // be sent as F frames to improve the quality
        if l_sub(st.global_avr_rate, l_sub(target, 983_040)) < 0 {
            // kick in bouncing back from Q to F
            st.q_to_f = 1;

            // average rate for next 600 ms = global_rate * 2 - rate of the past RATEWIN active
            // frames
            let avratetarg = l_sub(
                l_shl(l_mult0(RATEWIN, VBR_ADR_MAX_TARGET_X10_Q1), 13),
                st.global_avr_rate,
            ); // Q13

            // The percentage of frames that need to be sent as F, as a value * 1000 (10 % is 100),
            // later used to bump up that share of PPP frames to F frames.
            let mut l_tmp = l_mult0(RATEWIN, VBR_ADR_MAX_TARGET_X10_Q1);
            l_tmp = l_shl(l_tmp, 12);
            l_tmp = l_sub(avratetarg, l_tmp);
            let tmp = extract_h(l_shl(mult_32_16(l_tmp, 27307), 4));
            st.pattern_m = tmp;

            if st.pattern_m < 0 {
                st.pattern_m = 0; // no bump up will ever happen
            }
            if sub(st.pattern_m, 1000) > 0 {
                st.pattern_m = 1000; // 10 % of bump ups
            }

            st.patterncount = 0;
        } else {
            st.q_to_f = 0;
        }

        st.sum_of_rates = 0;
        st.numactive = 0;
    }

    st.numactive = add(st.numactive, 1);

    // sum the total number of bits (in kbytes) * 10 here: sum_of_rates += core_brate / 100
    let l_tmp = l_shl(mult_32_16(st.core_brate, 20972), 7);
    st.sum_of_rates = l_add(st.sum_of_rates, l_tmp);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Box<EncoderState> {
        Box::new(EncoderState::zeroed())
    }

    #[test]
    fn a_frame_below_the_window_only_accumulates_its_rate() {
        let mut st = state();
        st.core_brate = 13200;
        st.numactive = 3;
        update_average_rate(&mut st);
        assert_eq!(st.numactive, 4);
        assert_eq!(st.sum_of_rates, l_shl(mult_32_16(13200, 20972), 7));
        assert_eq!(st.rate_control, 0);
    }

    #[test]
    fn the_first_full_window_seeds_the_global_average_and_resets_the_window() {
        let mut st = state();
        st.core_brate = 13200;
        st.numactive = RATEWIN;
        st.sum_of_rates = 0;
        update_average_rate(&mut st);
        assert_eq!(st.frame_cnt_ratewin, 1);
        // the first window: the average is the (seeded) sum of rates, the sum restarts at this frame
        assert_eq!(st.numactive, 1);
        assert_eq!(st.sum_of_rates, l_shl(mult_32_16(13200, 20972), 7));
    }

    #[test]
    fn a_window_above_the_target_raises_the_snr_threshold_first() {
        let mut st = state();
        st.numactive = RATEWIN;
        st.frame_cnt_ratewin = 2000; // past the 1000 blocks: 0.99 / 0.01 smoothing
        st.global_avr_rate = i32::MAX / 4;
        st.sum_of_rates = i32::MAX / 4;
        st.snr_thld = 15000;
        update_average_rate(&mut st);
        assert_eq!(st.snr_thld, 15000 + 896);
    }
}
