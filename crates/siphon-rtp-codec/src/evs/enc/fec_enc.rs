//! TS 26.442 `lib_enc/FEC_enc_fx.c`: the frame erasure concealment side of the encoder: the
//! simulated decoder LSF estimate (TS 26.445 §5.2.2.1.5) and the FEC side information (signal
//! class, frame energy, last glottal pulse position) sent at the higher ACELP rates.

use crate::evs::cnst::{
    _ALPHA_S_FX, _ALPHA_UT_FX, _ALPHA_UU_FX, _ALPHA_U_FX_X_2, _ALPHA_VT_FX, _ALPHA_V_FX,
    ACELP_11K60, ACELP_16K40, ACELP_24K40, ACELP_32K, AUDIO, BETA_FEC_FX, FEC_BITS_CLS,
    FEC_BITS_ENR, FEC_BITS_POS, INACTIVE_CLAS, IND_FEC_CLAS, IND_FEC_ENR, IND_FEC_POS,
    INT_FS_16K_FX, INT_FS_FX, LG10_S3_0, L_FRAME, M, MODE1_LSF_GAP_FX, ONSET, SIN_ONSET,
    TRANSITION, UNVOICED, UNVOICED_CLAS, UNVOICED_TRANSITION, VOICED, VOICED_CLAS,
    VOICED_TRANSITION,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::findpulse::findpulse;
use crate::evs::com::frame_ener::frame_ener;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::lsf_tools::reorder_lsf;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{GEWB2_AVE_FX, UVWB_AVE_FX};
use crate::itu::basic_ops::{add, extract_h, l_mult, l_shl, mult, negate, shr, shr_r, sub};
use crate::itu::oper_32b::mpy_32_16;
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

/// `FEC_encode_fx`: write the FEC side information of the frame (GENERIC, VOICED, TRANSITION and
/// INACTIVE-as-generic coder types at core rates of 11.6 kbit/s and above): the class of the
/// signal (2 bits, not for VOICED), the energy of the synthesis (5 bits, from 16.4 kbit/s), the
/// position of the last glottal pulse of the previous frame (8 bits, from 32 kbit/s) and
/// `last_pulse_pos`, the position of the last glottal pulse of this frame for the next one (from
/// 24.4 kbit/s, else 0). `fpit` is the closed-loop fractional pitch per subframe, `res` the LP
/// residual, `synth` the synthesis.
#[allow(clippy::too_many_arguments)]
pub fn fec_encode(
    st: &mut EncoderState,
    synth: &[i16],
    coder_type: i16,
    clas: i16,
    fpit: &[i16],
    res: &[i16],
    last_pulse_pos: &mut i16,
    l_frame: i16,
    total_brate: i32,
    core_brate: i32,
    q_new: i16,
    shift: i16,
) {
    let mut sign: i16 = 0;
    let mut enr_q: i32 = 1;

    if sub(coder_type, UNVOICED) > 0
        && sub(coder_type, AUDIO) < 0
        && core_brate >= i32::from(ACELP_11K60)
    {
        // encode signal class (not needed for VC mode since it is clearly voiced) (2 bits)
        if sub(coder_type, VOICED) != 0 {
            let index = if sub(clas, UNVOICED_CLAS) == 0 {
                0
            } else if sub(clas, VOICED_TRANSITION) == 0 || sub(clas, UNVOICED_TRANSITION) == 0 {
                1
            } else if sub(clas, VOICED_CLAS) == 0 {
                2
            } else {
                3
            };
            push_indice(st, IND_FEC_CLAS, index, FEC_BITS_CLS);
        }

        // encode frame energy (5 bits)
        if total_brate >= i32::from(ACELP_16K40) && sub(coder_type, TRANSITION) != 0 {
            // GENERIC and VOICED frames
            let exp_enrq = frame_ener(
                l_frame,
                clas,
                synth,
                shr_r(fpit[sub(shr(l_frame, 6), 1) as usize], 6),
                &mut enr_q,
                l_frame,
                q_new,
                shift,
                1,
            );
            let enr_lg_frac = log2_norm_lc(enr_q);
            let enr_lg_ent = sub(30, exp_enrq);
            let l_tmp = mpy_32_16(enr_lg_ent, enr_lg_frac, LG10_S3_0);
            let mut tmp_s = extract_h(l_shl(l_tmp, 1));
            tmp_s = tmp_s.min(31);
            tmp_s = tmp_s.max(0);
            push_indice(st, IND_FEC_ENR, tmp_s as u16, FEC_BITS_ENR);
        }

        // encode last glottal pulse position (8 bits)
        if total_brate >= i32::from(ACELP_32K) && sub(coder_type, TRANSITION) != 0 {
            // GENERIC frames
            // take the 1st subframe pit, since it is easier to get on decoder side
            let tmp_fer_pitch = shr(fpit[0], 6);
            sign = 0;
            let mut maxi = *last_pulse_pos;
            if maxi < 0 {
                sign = 1;
                maxi = negate(maxi);
            }
            if sub(tmp_fer_pitch, 128) >= 0 {
                maxi = shr(maxi, 1);
            }
            if sub(maxi, 127) > 0 {
                maxi = 0;
            }
            if sign == 1 {
                maxi = add(maxi, 128); // use 8 bits (MSB represent the sign of the pulse)
            }
            push_indice(st, IND_FEC_POS, maxi as u16, FEC_BITS_POS);
        }

        let mut maxi: i16 = 0;
        // If bitrate < 24k4, then the pitch is not represented in the same domain (12.8k instead
        // of 16k)
        if sub(clas, VOICED_CLAS) >= 0 && total_brate >= i32::from(ACELP_24K40) {
            maxi = findpulse(
                l_frame,
                res,
                shr_r(fpit[sub(shr(l_frame, 6), 1) as usize], 6),
                0,
                &mut sign,
            );
            if sign == 1 {
                maxi = negate(maxi);
            }
        }
        *last_pulse_pos = maxi;
    } else {
        *last_pulse_pos = 0;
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
