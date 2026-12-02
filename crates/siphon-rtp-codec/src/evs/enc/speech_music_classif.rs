//! TS 26.442 `lib_enc/speech_music_classif_fx.c`: the speech / music classification and the
//! selection of the audio (GSC) coding.
//!
//! The decisions of the classifier select the technologies as
//!
//! | `sp_aud_decision1` | `sp_aud_decision2` | |
//! |---|---|---|
//! | 0 | 0 | ACELP (+ TD BWE) |
//! | 1 | 0 | ACELP (+ FD BWE) or HQ / LR-MDCT depending on the bit rate |
//! | 1 | 1 | GSC (+ FD BWE) or HQ / LR-MDCT depending on the bit rate |
//! | 0 | 1 | exceptionally GSC (+ FD BWE) instead of LR-MDCT at 13.2 kbit/s (WB / SWB) for sparse spectra |
//!
//! The file is split by what the functions do: `gmm` (`sp_mus_classif_gmm_fx`), `mixed`
//! (`music_mixed_classif_improv_fx` and the spectral features it uses), `tonal`
//! (`tonal_context_improv_fx`, `detect_sparseness_fx`); this file holds `speech_music_classif_fx`,
//! the second stage `sp_mus_classif_2nd_fx`, `var_cor_calc_fx` and `attack_det_fx`.
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

mod gmm;
mod mixed;
mod tonal;

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    ACELP_13K20, ACELP_24K40, ACELP_48K, AUDIO, GENERIC, L_FRAME, MAX_LT, MODE1, NB, NB_SUBFR,
    NOISE_LEVEL_SP0, QSCALE, SWB, TRANSITION, UNVOICED, VAR_COR_LEN, VOICED_CLAS, WB,
};
use crate::evs::com::stab_est::stab_est;
use crate::evs::com::tools::{maximum_32, var};
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{div_s, l_add, l_shl, l_shr, l_sub, norm_s, shl, sub};
use crate::itu::stl2009::{l_mac0, l_mult0, mac_r};
use gmm::sp_mus_classif_gmm;
use mixed::music_mixed_classif_improv;
use tonal::{detect_sparseness, tonal_context_improv};

/// `ATT_NSEG`
const ATT_NSEG: usize = 32;
/// `ATT_SEG_LEN`
const ATT_SEG_LEN: usize = L_FRAME as usize / ATT_NSEG;
/// `ATT_3LSUB_POS`
const ATT_3LSUB_POS: i16 = 3 * ATT_NSEG as i16 / NB_SUBFR;
/// `ATT_3LSUB_POS_16k`: (short)((4.0 * ATT_NSEG / NB_SUBFR16k) + 0.5)
const ATT_3LSUB_POS_16K: i16 = 26;

/// `speech_music_classif_fx`: the speech / music classification of the frame. Gives the first and
/// second stage decisions (`sp_aud_decision1` / `sp_aud_decision2`; `sp_aud_decision0` keeps the
/// first stage one), may change the `coder_type` and the `attack_flag` (a TC or GSC attack) and
/// returns the noise log probability flag for the noise estimation (`high_lpn_flag`).
///
/// `new_inp` is the new input signal, `inp` the input signal to locate the attack in (`L_FRAME`
/// samples), `ps` the energy spectrum (Q`q_inp + QSCALE`), `eps_p` the LP prediction errors
/// (Q`q_esp`).
#[allow(clippy::too_many_arguments)]
pub fn speech_music_classif(
    st: &mut EncoderState,
    sp_aud_decision0: &mut i16,
    sp_aud_decision1: &mut i16,
    sp_aud_decision2: &mut i16,
    new_inp: &[i16],
    inp: &[i16],
    vad_flag: i16,
    local_vad: i16,
    local_vad_he_sad: i16,
    pitch: &[i16],
    voicing: &[i16],
    lsp_new: &[i16],
    cor_map_sum: i16,
    eps_p: &[i32],
    ps: &[i32],
    etot: i16,
    old_cor: i16,
    coder_type: &mut i16,
    attack_flag: &mut i16,
    non_sta: i16,
    rel_e: i16,
    q_esp: i16,
    q_inp: i16,
    high_lpn_flag: &mut i16,
    flag_spitch: i16,
) {
    let (decision1, features) = sp_mus_classif_gmm(
        st,
        local_vad_he_sad,
        pitch,
        voicing,
        lsp_new,
        cor_map_sum,
        eps_p,
        ps,
        non_sta,
        rel_e,
        q_esp,
    );
    *sp_aud_decision1 = decision1;
    *high_lpn_flag = features.high_lpn_flag;
    let (voi_fv, cor_map_sum_fv, lpc_err) =
        (features.voi_fv, features.cor_map_sum_fv, features.lpc_err);

    if sub(st.codec_mode, MODE1) == 0 || l_sub(st.sr_core, 12800) == 0 {
        if st.opt_sc_vbr == 0 && l_sub(st.total_brate, i32::from(ACELP_24K40)) != 0 {
            music_mixed_classif_improv(
                st,
                new_inp,
                sp_aud_decision1,
                vad_flag,
                voicing,
                eps_p,
                q_esp,
                etot,
                old_cor,
                cor_map_sum,
            );
        }

        *sp_aud_decision0 = *sp_aud_decision1;
        *sp_aud_decision2 = *sp_aud_decision1;

        if sub(st.bwidth, NB) > 0 {
            sp_mus_classif_2nd(
                st,
                *sp_aud_decision1,
                sp_aud_decision2,
                pitch,
                etot,
                coder_type,
                attack_flag,
                inp,
                q_inp - 1,
                local_vad,
                vad_flag,
            );

            // avoid switch to AUDIO/MUSIC class for very short stable high pitch and/or stable
            // pitch with high correlation at low bitrates
            if flag_spitch != 0
                && sub(st.bwidth, WB) == 0
                && l_sub(st.total_brate, i32::from(ACELP_13K20)) < 0
            {
                *sp_aud_decision2 = 0;
            }
        }

        if st.opt_sc_vbr == 0 && l_sub(st.total_brate, i32::from(ACELP_24K40)) != 0 {
            tonal_context_improv(
                st,
                ps,
                sp_aud_decision1,
                sp_aud_decision2,
                vad_flag,
                pitch,
                voicing,
                voi_fv,
                cor_map_sum_fv,
                lpc_err,
                q_inp + QSCALE - 2,
            );
        }

        if st.opt_sc_vbr == 0
            && l_sub(st.total_brate, i32::from(ACELP_13K20)) == 0
            && sub(vad_flag, 1) == 0
            && (sub(st.bwidth, WB) == 0 || sub(st.bwidth, SWB) == 0)
        {
            detect_sparseness(
                st,
                local_vad_he_sad,
                sp_aud_decision1,
                sp_aud_decision2,
                voi_fv,
            );
        }

        if sub(st.lp_noise, 3072) > 0 {
            *sp_aud_decision1 = 0;
            *sp_aud_decision2 = 0;
        }

        st.gsc_noisy_speech = 0;
        if sub(vad_flag, 1) == 0
            && l_sub(st.total_brate, i32::from(ACELP_13K20)) >= 0
            && l_sub(st.total_brate, i32::from(ACELP_24K40)) < 0
            && sub(st.lp_noise, 3072) > 0
            && *sp_aud_decision1 == 0
            && sub(st.bwidth, SWB) >= 0
            && sub(st.coder_type_raw, UNVOICED) == 0
        {
            st.gsc_noisy_speech = 1;
        }

        if sub(st.codec_mode, MODE1) == 0 && (*sp_aud_decision2 != 0 || st.gsc_noisy_speech != 0) {
            *coder_type = AUDIO;
            st.noise_lev = NOISE_LEVEL_SP0;
        }
    } else {
        *sp_aud_decision0 = *sp_aud_decision1;
    }
}

/// `sp_mus_classif_2nd_fx`: the second stage classifier, converting music to speech for onsets
/// (attacks) and stable correlated signals; sets the `attack_flag` and may select the TRANSITION
/// (TC) or GENERIC coder type. `inp` is the input signal (`L_FRAME` samples) with scaling `qx`.
#[allow(clippy::too_many_arguments)]
fn sp_mus_classif_2nd(
    st: &mut EncoderState,
    sp_aud_decision1: i16,
    sp_aud_decision2: &mut i16,
    pitch: &[i16],
    etot: i16,
    coder_type: &mut i16,
    attack_flag: &mut i16,
    inp: &[i16],
    qx: i16,
    local_vad: i16,
    vad_flag: i16,
) {
    *attack_flag = 0;

    let _ = stab_est(
        etot,
        &mut st.gsc_lt_diff_etot,
        &mut st.gsc_mem_etot,
        &mut st.gsc_nb_thr_3,
        &mut st.gsc_nb_thr_1,
        &mut st.gsc_thres,
        &mut st.gsc_last_music_flag,
        vad_flag,
    );

    var_cor_calc(
        st.old_corr,
        &mut st.mold_corr,
        &mut st.var_cor_t,
        &mut st.high_stable_cor,
    );

    let attack = attack_det(inp, qx, st.clas, local_vad, *coder_type, st.total_brate);

    if sub(sp_aud_decision1, 1) == 0 {
        if sub(st.ener_rat, 5898) < 0 && sub(st.lt_dec_thres, 7680) > 0 {
            *sp_aud_decision2 = 0;
        } else if sub(st.high_stable_cor, 1) == 0 && sub(pitch[0], 130) >= 0 {
            *sp_aud_decision2 = 0;
            if sub(st.codec_mode, MODE1) == 0 && sub(*coder_type, TRANSITION) == 0 {
                *coder_type = GENERIC;
            }
        } else if sub(st.gsc_lt_diff_etot[MAX_LT as usize - 1], 1152) > 0
            && sub(
                sub(
                    st.gsc_lt_diff_etot[MAX_LT as usize - 1],
                    st.gsc_lt_diff_etot[MAX_LT as usize - 2],
                ),
                2560,
            ) > 0
        {
            // 10.0 in Q8
            if sub(st.tc_cnt, 1) == 0 {
                *sp_aud_decision2 = 0;
                if sub(st.codec_mode, MODE1) == 0 {
                    *coder_type = TRANSITION;
                }
            } else if sub(attack, ATT_3LSUB_POS) >= 0 {
                *sp_aud_decision2 = 0;
                *attack_flag = 1;
                if sub(st.codec_mode, MODE1) == 0 {
                    *coder_type = TRANSITION;
                }
            } else if sub(attack, ATT_SEG_LEN as i16 / 2) >= 0 {
                *attack_flag = 1;
            }
        }
    } else if sub(local_vad, 1) == 0
        && sub(*coder_type, GENERIC) == 0
        && ((sub(attack, ATT_3LSUB_POS) >= 0 && l_sub(st.total_brate, i32::from(ACELP_24K40)) < 0)
            || (sub(attack, ATT_3LSUB_POS_16K) >= 0
                && l_sub(st.total_brate, i32::from(ACELP_24K40)) >= 0
                && l_sub(st.total_brate, ACELP_48K) < 0))
    {
        *attack_flag = 1;
        if sub(st.codec_mode, MODE1) == 0 {
            *coder_type = TRANSITION;
        }
    }
}

/// `var_cor_calc_fx`: the variance of the correlation over the last `VAR_COR_LEN` frames
/// (`var_cor_t`): `high_stable_cor` is set for a stable high correlation (`mold_corr` > 0.8 and a
/// variance below 2 in Q11); `mold_corr` is the smoothed old correlation.
fn var_cor_calc(
    old_corr: i16,
    mold_corr: &mut i16,
    var_cor_t: &mut [i16],
    high_stable_cor: &mut i16,
) {
    var_cor_t.copy_within(0..VAR_COR_LEN as usize - 1, 1); // Q11
    var_cor_t[0] = old_corr;

    let var_cor = var(var_cor_t, 11, VAR_COR_LEN);

    *high_stable_cor = 0;
    if sub(*mold_corr, 26214) > 0 && sub(var_cor, 2) < 0 {
        *high_stable_cor = 1;
    }

    *mold_corr = mac_r(l_mult0_16(3277, old_corr), 29491, *mold_corr); // Q15
}

/// `L_mult(var1, var2)` of the reference's `var_cor_calc_fx`.
fn l_mult0_16(var1: i16, var2: i16) -> i32 {
    crate::itu::basic_ops::l_mult(var1, var2)
}

/// `attack_det_fx`: the position of an attack in the 32 segments of the frame (0 for none): the
/// segment of maximum energy, kept only when the energy before it (and in the 3rd subframe
/// region) is low enough. `inp` is the input signal (`L_FRAME` samples) with scaling `qx`.
fn attack_det(
    inp: &[i16],
    qx: i16,
    last_clas: i16,
    local_vad: i16,
    coder_type: i16,
    total_brate: i32,
) -> i16 {
    let mut finc = [0i32; ATT_NSEG];

    let mut att_3lsub_pos = ATT_3LSUB_POS;
    if l_sub(total_brate, i32::from(ACELP_24K40)) >= 0 {
        att_3lsub_pos = ATT_3LSUB_POS_16K;
    }

    for i in 0..ATT_NSEG {
        let mut l_tmp = l_mult0(inp[i * ATT_SEG_LEN], inp[i * ATT_SEG_LEN]); // 2*Qx
        for j in 1..ATT_SEG_LEN {
            l_tmp = l_mac0(l_tmp, inp[i * ATT_SEG_LEN + j], inp[i * ATT_SEG_LEN + j]);
            // 2*Qx
        }
        finc[i] = l_tmp;
    }

    let mut etmp = 0;
    let mut attack = maximum_32(&finc, ATT_NSEG as i16, &mut etmp);

    if sub(local_vad, 1) == 0 && sub(coder_type, GENERIC) == 0 {
        // Detect if there is a strong onset in the last subframe: if detected, TC is used to
        // better code the onset
        let mut exp1 = norm_s(att_3lsub_pos);
        let mut tmp = div_s(shl(1, sub(14, exp1)), att_3lsub_pos); // Q(29-exp1)
        let mut l_tmp = l_shr(finc[0], qx); // Qx
        for i in 1..att_3lsub_pos as usize {
            l_tmp = l_add(l_tmp, l_shr(finc[i], qx)); // Qx
        }
        l_tmp = mult_32_16(l_tmp, tmp); // Q(14-exp1+Qx)
        let etmp = l_shl(l_tmp, sub(exp1, 14)); // Qx

        let tmp1 = sub(ATT_NSEG as i16, attack);
        exp1 = norm_s(tmp1);
        tmp = div_s(shl(1, sub(14, exp1)), tmp1); // Q(29-exp1)
        l_tmp = l_shr(finc[attack as usize], qx); // Qx
        for i in 1..tmp1 as usize {
            l_tmp = l_add(l_tmp, l_shr(finc[i + attack as usize], qx)); // Qx
        }
        l_tmp = mult_32_16(l_tmp, tmp); // Q(14-exp1+Qx)
        let etmp2 = l_shl(l_tmp, sub(exp1, 14)); // Qx

        if l_sub(etmp, l_shr(etmp2, 3)) > 0 {
            attack = 0;
        }

        if sub(last_clas, VOICED_CLAS) == 0
            && l_sub(l_add(l_shl(etmp, 4), l_shl(etmp, 2)), etmp2) > 0
        {
            attack = 0;
        }

        if attack > 0 {
            let etmp2 = l_add(finc[attack as usize], 0);
            let etmp = mult_32_16(etmp2, 16384); // etmp2 / 2.0 = (etmp2 * 0.5)
            for i in 2..(ATT_3LSUB_POS - 2) as usize {
                if l_sub(finc[i], etmp) > 0 {
                    attack = 0;
                    break;
                }
            }
        }
    } else if attack > 0 {
        let etmp2 = l_add(finc[attack as usize], 0);
        let etmp = mult_32_16(etmp2, 25206); // etmp2 / 1.3 = (etmp2 * 0.76923)
        for i in 2..(att_3lsub_pos - 2) as usize {
            if sub(i as i16, attack) != 0 && l_sub(finc[i], etmp) > 0 {
                attack = 0;
                break;
            }
        }
    }

    attack
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_without_energy_has_no_attack() {
        let inp = [0i16; 256];
        assert_eq!(attack_det(&inp, 0, 0, 1, GENERIC, 13200), 0);
    }

    #[test]
    fn a_burst_in_the_last_subframe_is_an_attack() {
        let mut inp = [10i16; 256];
        for sample in &mut inp[200..216] {
            *sample = 8000;
        }
        let attack = attack_det(&inp, 0, 0, 1, GENERIC, 13200);
        assert_eq!(attack, 25);
    }

    #[test]
    fn a_stable_correlation_sets_the_high_stable_flag_and_smooths_the_old_one() {
        let mut mold_corr = 30000;
        let mut var_cor_t = [30000i16; 10];
        let mut high_stable_cor = 0;
        var_cor_calc(30000, &mut mold_corr, &mut var_cor_t, &mut high_stable_cor);
        assert_eq!(high_stable_cor, 1);
        assert!((29900..30100).contains(&mold_corr), "{mold_corr}");
    }

    #[test]
    fn a_non_mode1_frame_at_another_core_rate_copies_the_first_stage_decision() {
        let mut st = Box::new(EncoderState::zeroed());
        st.codec_mode = 2;
        st.sr_core = 16000;
        let (mut d0, mut d1, mut d2) = (9, 9, 9);
        let mut coder_type = GENERIC;
        let mut attack_flag = 0;
        let mut high_lpn_flag = 0;
        speech_music_classif(
            &mut st,
            &mut d0,
            &mut d1,
            &mut d2,
            &[0; 256],
            &[0; 256],
            0,
            0,
            0,
            &[100; 3],
            &[0; 3],
            &[0; 16],
            0,
            &[1 << 20; 17],
            &[1 << 16; 80],
            0,
            0,
            &mut coder_type,
            &mut attack_flag,
            0,
            0,
            10,
            0,
            &mut high_lpn_flag,
            0,
        );
        assert_eq!(d0, d1);
        assert_eq!(d2, 9);
    }
}
