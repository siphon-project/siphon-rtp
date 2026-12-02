//! TS 26.442 `lib_enc/tfa_enc.c`: the temporal flatness adjustment's envelope of the SHB target
//! (`tfaCalcEnv_fx`) and the flatness decision of the SHB encoder (`tfaEnc_TBE_fx`).
//!
//! `Overflow` and `Carry`: nothing here reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::cnst::{L_TEC_TFA_SUBFR16K, N_TEC_TFA_SUBFR, TCX_20_CORE};
use crate::evs::com::basop_util::basop_util_log2;
use crate::itu::basic_ops::{add, l_add, l_deposit_h, l_shl, l_shr, l_sub, norm_l, shr, sub};
use crate::itu::stl2009::l_mac0;

/// `tfaCalcEnv_fx`: the energies `enr[0..N_TEC_TFA_SUBFR]` of the consecutive `L_TEC_TFA_SUBFR16k`
/// sample sub-frames of the SHB target `shb_speech`.
pub fn tfa_calc_env(shb_speech: &[i16], enr: &mut [i32]) {
    let mut k = 0usize;
    for energy in enr.iter_mut().take(N_TEC_TFA_SUBFR as usize) {
        *energy = 0;
        for _ in 0..L_TEC_TFA_SUBFR16K {
            *energy = l_mac0(*energy, shb_speech[k], shb_speech[k]);
            k += 1;
        }
    }
}

/// `tfaEnc_TBE_fx`: the TFA flag of the frame from the sub-frame energies `enr` (Q`q_enr`), the
/// core of the previous frame, the voicing (Q15) and the pitch (Q6) of the four sub-frames: set
/// when the frame is loud enough and either voiced and flat (geometric mean close to the
/// arithmetic one) or, after a TCX20 frame, flat and unvoiced.
pub fn tfa_enc_tbe(
    enr: &[i32],
    last_core: i16,
    voicing: &[i16],
    pitch_buf: &[i16],
    q_enr: i16,
) -> i16 {
    // 10000.0 / N_TEC_TFA_SUBFR in Q_enr
    let m_a_bottom = l_shl(625, q_enr);

    let mut tfa_flag = 0i16;

    // m_g: geometrical mean, m_a: arithmetical mean
    let mut m_a = 0i32;
    let mut m_g = 0i32;

    for &energy in enr.iter().take(N_TEC_TFA_SUBFR as usize) {
        if energy != 0 {
            // Q_enr
            m_a = l_add(m_a, l_shr(energy, 4));
            let mut exp = norm_l(energy);
            let mut log = basop_util_log2(l_shl(energy, exp));
            exp = sub(sub(31, exp), q_enr);
            log = l_add(l_shl(l_deposit_h(exp), 9), log);
            m_g = l_add(m_g, l_shr(log, 4));
        }
    }

    // energy lower limit
    if l_sub(m_a, m_a_bottom) < 0 {
        tfa_flag = 0;
    } else {
        let mut exp = norm_l(m_a);
        let log = basop_util_log2(l_shl(m_a, exp));
        exp = sub(sub(31, exp), q_enr);
        // Q25
        let m_a_log = l_add(l_shl(l_deposit_h(exp), 9), log);
        // log10(0.7f)/log10(2.f) in Q25
        let threshold_voiced = l_add(m_a_log, -17_266_211);
        // log10(0.5f)/log10(2.f) in Q25
        let threshold_unvoiced = l_add(m_a_log, -33_554_432);

        let voicing_sum = add(shr(voicing[0], 1), shr(voicing[1], 1));

        let mut pitch_buf_sum = shr(add(shr(pitch_buf[0], 1), shr(pitch_buf[1], 1)), 1);
        pitch_buf_sum = add(
            pitch_buf_sum,
            shr(add(shr(pitch_buf[2], 1), shr(pitch_buf[3], 1)), 1),
        );

        // 110 in Q6, 0.70 in Q15
        if (l_sub(m_g, threshold_voiced) > 0
            && sub(pitch_buf_sum, 7040) > 0
            && sub(voicing_sum, 22938) > 0)
            || (sub(last_core, TCX_20_CORE) == 0
                && l_sub(m_g, threshold_unvoiced) > 0
                && sub(voicing_sum, 22938) < 0)
        {
            tfa_flag = 1;
        }
    }

    tfa_flag
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_sub_frame_energy_sums_its_own_samples() {
        let mut speech = [0i16; 320];
        speech[0] = 3;
        speech[19] = -4;
        speech[20] = 5;
        speech[319] = 7;
        let mut enr = [99i32; 16];
        tfa_calc_env(&speech, &mut enr);
        assert_eq!(enr[0], 9 + 16);
        assert_eq!(enr[1], 25);
        assert_eq!(enr[15], 49);
        assert!(enr[2..15].iter().all(|&energy| energy == 0));
    }

    #[test]
    fn a_quiet_frame_never_sets_the_flag() {
        let enr = [0i32; 16];
        assert_eq!(
            tfa_enc_tbe(&enr, TCX_20_CORE, &[32767; 3], &[8000; 4], 0),
            0
        );
    }

    #[test]
    fn a_loud_flat_voiced_frame_sets_the_flag_and_a_flat_unvoiced_one_only_after_tcx20() {
        let enr = [1_000_000i32; 16];
        assert_eq!(tfa_enc_tbe(&enr, 0, &[30000; 3], &[8000; 4], 0), 1);
        // pitch below 110 (Q6): not set
        assert_eq!(tfa_enc_tbe(&enr, 0, &[30000; 3], &[6000; 4], 0), 0);
        // unvoiced (voicing sum below 0.70): only after a TCX20 frame
        assert_eq!(tfa_enc_tbe(&enr, 0, &[10000; 3], &[8000; 4], 0), 0);
        assert_eq!(
            tfa_enc_tbe(&enr, TCX_20_CORE, &[10000; 3], &[8000; 4], 0),
            1
        );
    }
}
