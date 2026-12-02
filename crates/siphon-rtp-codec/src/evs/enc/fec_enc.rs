//! TS 26.442 `lib_enc/FEC_enc_fx.c`: the encoder's simulation of the decoder's frame erasure
//! concealment (TS 26.445 §5.2.2.1.5).

use crate::evs::cnst::{
    _ALPHA_S_FX, _ALPHA_UT_FX, _ALPHA_UU_FX, _ALPHA_U_FX_X_2, _ALPHA_VT_FX, _ALPHA_V_FX, AUDIO,
    BETA_FEC_FX, INACTIVE_CLAS, INT_FS_16K_FX, INT_FS_FX, L_FRAME, M, MODE1_LSF_GAP_FX, ONSET,
    SIN_ONSET, UNVOICED, UNVOICED_CLAS, UNVOICED_TRANSITION, VOICED_CLAS,
};
use crate::evs::com::lsf_tools::reorder_lsf;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{GEWB2_AVE_FX, UVWB_AVE_FX};
use crate::itu::basic_ops::{add, l_mult, mult, sub};
use crate::itu::stl2009::mac_r;

/// `FEC_lsf_estim_enc_fx`: simulate the LSF estimation of a decoder that lost this frame (only one
/// erased frame is considered) into `lsf`. The estimate is used to check the LSF stability and may
/// force the safety-net quantiser in the next frame.
pub fn fec_lsf_estim_enc(st: &EncoderState, l_frame: i16, lsf: &mut [i16]) {
    let mut lsf_mean = [0i16; M as usize];
    if sub(l_frame, L_FRAME) == 0 {
        lsf_mean.copy_from_slice(&UVWB_AVE_FX);
    } else {
        lsf_mean.copy_from_slice(&GEWB2_AVE_FX);
    }

    // Initialize the alpha factor
    let alpha: i16 = if sub(st.last_coder_type, UNVOICED) == 0 {
        // clearly unvoiced
        _ALPHA_UU_FX
    } else if sub(st.last_coder_type, AUDIO) == 0 || sub(st.clas, INACTIVE_CLAS) == 0 {
        32604
    } else if sub(st.clas, UNVOICED_CLAS) == 0 {
        // if stable, do not flatten the spectrum in the first erased frame
        // alpha = st->stab_fac * (1.0f - 2.0f*ALPHA_U) + 2.0f*ALPHA_U
        add(
            mult(st.stab_fac, (32768 - i32::from(_ALPHA_U_FX_X_2)) as i16),
            _ALPHA_U_FX_X_2,
        )
    } else if sub(st.clas, UNVOICED_TRANSITION) == 0 {
        _ALPHA_UT_FX
    } else if sub(st.clas, VOICED_CLAS) == 0 || sub(st.clas, ONSET) == 0 {
        // clearly voiced - mild convergence to the CNG spectrum for the first three erased frames
        _ALPHA_V_FX
    } else if sub(st.clas, SIN_ONSET) == 0 {
        _ALPHA_S_FX
    } else {
        // long erasures and onsets - rapid convergence to the CNG spectrum
        _ALPHA_VT_FX
    };

    // Extrapolate LSF vector
    let tmp = sub(32767, alpha);
    for i in 0..M as usize {
        // lsf_mean[i] = BETA_FEC * lsf_mean[i] + (1 - BETA_FEC) * st->lsf_adaptive_mean[i]
        lsf_mean[i] = mac_r(
            l_mult(BETA_FEC_FX, lsf_mean[i]),
            (32768 - i32::from(BETA_FEC_FX)) as i16,
            st.lsf_adaptive_mean[i],
        );

        // move old LSF vector towards the mean LSF vector
        // lsf[i] = alpha * st->lsf_old[i] + (1.0f - alpha) * lsf_mean[i]
        lsf[i] = mac_r(l_mult(alpha, st.lsf_old[i]), tmp, lsf_mean[i]);
    }

    // check LSF stability through LSF ordering
    if sub(l_frame, L_FRAME) == 0 {
        reorder_lsf(lsf, MODE1_LSF_GAP_FX, M, i32::from(INT_FS_FX));
    } else {
        // L_frame == L_FRAME16k
        reorder_lsf(lsf, MODE1_LSF_GAP_FX, M, i32::from(INT_FS_16K_FX));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Box<EncoderState> {
        Box::new(EncoderState::zeroed())
    }

    #[test]
    fn an_unvoiced_last_frame_keeps_the_old_lsfs_apart_from_the_ordering() {
        let mut st = state();
        st.last_coder_type = UNVOICED;
        for (i, value) in st.lsf_old.iter_mut().enumerate() {
            *value = 400 * (i as i16 + 1);
        }
        let mut lsf = [0i16; 16];
        fec_lsf_estim_enc(&st, L_FRAME, &mut lsf);
        // alpha = 32767: the estimate is the old vector (to rounding)
        for i in 0..16 {
            assert!(
                (i32::from(lsf[i]) - i32::from(st.lsf_old[i])).abs() <= 1,
                "{i}"
            );
        }
    }

    #[test]
    fn the_estimate_is_ordered_with_the_minimum_gap() {
        let mut st = state();
        st.clas = VOICED_CLAS;
        st.lsf_old = [1000; 16];
        let mut lsf = [0i16; 16];
        fec_lsf_estim_enc(&st, L_FRAME, &mut lsf);
        for i in 1..16 {
            assert!(lsf[i] >= lsf[i - 1] + MODE1_LSF_GAP_FX - 1, "{i}");
        }
    }
}
