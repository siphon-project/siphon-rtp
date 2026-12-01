//! TS 26.442 `lib_enc/long_enr.c`: long-term averages of the total noise energy and of the
//! active speech energy.

use crate::evs::enc::nois_est::noise_est_ar1_qx;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{add, sub};

/// `long_enr_fx`: update `lp_noise` from the current total noise and, on active speech without
/// high background noise, `lp_speech` from `etot` (Q8).
///
/// `local_vad_he_sad` is the HE-SAD flag without hangover.
pub fn long_enr(st: &mut EncoderState, etot: i16, local_vad_he_sad: i16, high_lpn_flag: i16) {
    // Compute long term estimate of total noise energy and total active speech energy
    if sub(st.ini_frame, 4) < 0 {
        st.lp_noise = st.total_noise;
        let tmp = add(st.lp_noise, 2560); // 10.0 in Q8
        st.lp_speech = st.lp_speech.max(tmp);
    } else {
        // if ( st->ini_frame < 150 ) { st->lp_noise = 0.95f * st->lp_noise + 0.05f * st->totalNoise; }
        // else { st->lp_noise = 0.98f * st->lp_noise + 0.02f * st->totalNoise; }
        let mut alpha = 655; // 0.02 Q15
        if sub(st.ini_frame, 150) < 0 {
            // should match HE_LT_CNT_INIT_FX
            alpha = 1638; // 0.05 Q15
        }
        st.lp_noise = noise_est_ar1_qx(st.total_noise, st.lp_noise, alpha); // Q8 state, alpha in Q15

        if local_vad_he_sad != 0 && high_lpn_flag == 0 {
            if sub(sub(st.lp_speech, etot), 10 * 256) < 0 {
                // 10.0 in Q8
                // st->lp_speech = 0.98f * st->lp_speech + 0.02f * Etot;
                st.lp_speech = noise_est_ar1_qx(etot, st.lp_speech, 655); // Q8 state, 0.02 in Q15
            } else {
                st.lp_speech = sub(st.lp_speech, 13); // st->lp_speech = st->lp_speech - 0.05f; linear decay
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_frames_track_the_total_noise_and_keep_speech_ten_db_above_it() {
        let mut st = Box::new(EncoderState::zeroed());
        st.ini_frame = 2;
        st.total_noise = 1000;
        st.lp_speech = 100;
        long_enr(&mut st, 0, 1, 0);
        assert_eq!(st.lp_noise, 1000);
        assert_eq!(st.lp_speech, 3560);
    }

    #[test]
    fn active_speech_far_above_the_average_decays_it_linearly() {
        let mut st = Box::new(EncoderState::zeroed());
        st.ini_frame = 500;
        st.lp_speech = 20000;
        // lp_speech - etot = 20000 - 100 >= 2560: linear decay by 13.
        long_enr(&mut st, 100, 1, 0);
        assert_eq!(st.lp_speech, 19987);
        // No update when the HE-SAD flag is clear or the background is noisy.
        long_enr(&mut st, 100, 0, 0);
        long_enr(&mut st, 100, 1, 1);
        assert_eq!(st.lp_speech, 19987);
    }
}
