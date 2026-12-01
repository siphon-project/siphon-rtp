//! TS 26.442 `lib_enc/vad_param_updt_fx.c`: update of the parameters the VAD and the DTX use.

use crate::evs::cnst::{M, SID_2K40};
use crate::evs::com::lsf_tools::a2rc;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{abs_s, add, l_mac, l_mult, mult, round_word, sub};

/// `vad_param_updt_fx`: spectral tilt tracking that triggers a SID frame (EVS only), the counter
/// of consecutive voiced frames and the voicing of the last frame.
///
/// `pitch` and `voicing` hold the three half-frame open-loop values (Q0, Q15), `old_pitch1` the
/// last frame's, `corr_shift` is Q15 and `az` the unquantised LP coefficients (Q12) whose first
/// subframe starts at `az[0]`. The reference's `vad_flag` parameter is left out: its only use is a
/// copy into a temporary that is overwritten before it is read.
pub fn vad_param_updt(
    st: &mut EncoderState,
    pitch: &[i16],
    voicing: &[i16],
    old_pitch1: i16,
    corr_shift: i16,
    az: &[i16],
) {
    if st.opt_amr_wb == 0 {
        // after function dtx_fx, the "vad_flag" parameter can not be used for SID scheduling purposes
        // any longer as dtx_fx can schedules active frames even if the initial analyzed vad_flag is 0
        let mut tmp_active_flag = 0;
        if st.core_brate != i32::from(SID_2K40) && st.core_brate != 0 {
            // Note, core_brate_fx can be -1
            tmp_active_flag = 1; // reqires active coding according to dtx_fx logic
        }
        if st.opt_dtx_on != 0 && tmp_active_flag == 0 && sub(st.ini_frame, 3) > 0 {
            // update the counter of consecutive inactive frames in DTX
            st.consec_inactive = add(st.consec_inactive, 1);
            if sub(st.consec_inactive, 5) > 0 {
                st.consec_inactive = 5;
            }

            if sub(st.consec_inactive, 5) == 0 {
                // compute spectral tilt parameter
                let mut refl = [0i16; M as usize + 1];
                a2rc(az, 1, &mut refl, M); // i: Az in Q12, o: refl in Q15

                if sub(st.spectral_tilt_reset, 1) == 0 {
                    st.spectral_tilt_reset = 0;
                    st.running_avg = refl[0]; // Q15
                    st.ra_deltasum = 0; // Q15
                }

                // st->ra_deltasum += (0.80f * st->running_avg + 0.20f * refl[0]) - st->running_avg;
                // st->running_avg = 0.80f * st->running_avg + 0.20f * refl[0];
                let tmp1 = mult(6553, st.running_avg); // = -0.80f * st->running_avg + st->running_avg
                let tmp2 = mult(6553, refl[0]);
                st.ra_deltasum = add(st.ra_deltasum, sub(tmp2, tmp1));

                let tmp1 = mult(26214, st.running_avg);
                st.running_avg = add(tmp1, tmp2);

                if sub(abs_s(st.ra_deltasum), 6553) > 0 {
                    // 0.2 in Q15
                    st.spectral_tilt_reset = 1;
                    st.running_avg = 0;
                    st.ra_deltasum = 0;
                    st.trigger_sid = 1;
                }
            }
        } else {
            st.trigger_sid = 0;
            st.consec_inactive = 0;
        }

        if st.trigger_sid == 1 {
            if st.cng_cnt >= 8 {
                // Declare SID frame due to spectral tilt changes
                st.cnt_sid = 1;
                st.core_brate = i32::from(SID_2K40);
                st.trigger_sid = 0;
            } else if st.core_brate == i32::from(SID_2K40) {
                // SID fame has already been declared before
                st.trigger_sid = 0;
            }
        }
    }

    // (voicing[0] + voicing[1] + voicing[2]) / 3  + corr_shift
    let mut l_tmp = l_mult(voicing[0], 10923);
    l_tmp = l_mac(l_tmp, voicing[1], 10923);
    l_tmp = l_mac(l_tmp, voicing[2], 10923); // Q15
    l_tmp = l_mac(l_tmp, corr_shift, 32767); // Q15
    let voice_tmp = round_word(l_tmp); // Q15

    // abs(pitch[0] - *pitO) + abs(pitch[1] - pitch[0]) + abs(pitch[2] - pitch[1])
    let mut pitch_tmp = abs_s(sub(pitch[0], old_pitch1)); // Q0
    pitch_tmp = add(pitch_tmp, abs_s(sub(pitch[1], pitch[0]))); // Q0
    pitch_tmp = add(pitch_tmp, abs_s(sub(pitch[2], pitch[1]))); // Q0

    // if( (voicing[0] + voicing[1] + voicing[2]) / 3 + corr_shift > 0.65 &&
    //     (short)(abs(pitch[0] - st->pitO) + abs(pitch[1] - pitch[0]) + abs(pitch[2] - pitch[1])) / 3 < 14 )
    //     (st->voiced_burst)++; else st->voiced_burst = 0;
    st.voiced_burst = add(st.voiced_burst, 1);
    if sub(voice_tmp, 21299) <= 0 || sub(pitch_tmp, 42) >= 0 {
        // 0.65 in Q15; 3*14 = 42 Q0
        st.voiced_burst = 0;
    }

    // Update previous voicing value for next frame use
    st.voicing_old = voice_tmp;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn voiced_state(burst: i16) -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.opt_amr_wb = 1;
        st.voiced_burst = burst;
        st
    }

    #[test]
    fn a_steady_voiced_frame_extends_the_burst_and_records_the_voicing() {
        let mut st = voiced_state(2);
        // Three half-frames at voicing 0.9 (29491), no correction, steady pitch.
        vad_param_updt(&mut st, &[100, 100, 100], &[29491; 3], 100, 0, &[0; 17]);
        assert_eq!(st.voiced_burst, 3);
        assert_eq!(st.voicing_old, 29492); // 3 * 0.9 / 3: the weights 10923 sum to 32769
    }

    #[test]
    fn weak_voicing_or_a_pitch_jump_ends_the_burst() {
        let mut st = voiced_state(5);
        vad_param_updt(&mut st, &[100, 100, 100], &[16384; 3], 100, 0, &[0; 17]);
        assert_eq!(st.voiced_burst, 0);
        let mut st = voiced_state(5);
        // abs(160-100) + 0 + 0 = 60 >= 42
        vad_param_updt(&mut st, &[160, 160, 160], &[29491; 3], 100, 0, &[0; 17]);
        assert_eq!(st.voiced_burst, 0);
    }
}
