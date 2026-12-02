//! TS 26.442 `lib_enc/find_uv.c`: the decision about the coder type of a frame (unvoiced,
//! voiced, generic; `find_uv_fx`) and the energy decrease after a spike (`find_ener_decrease_fx`).
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{AMR_WB_CORE, E_MIN_FX, GENERIC, NB, NB_SSF, SSF, UNVOICED, VOICED};
use crate::evs::com::tools::{copy32, emaximum};
use crate::evs::enc::core_enc_switch::core_coder_mode_switch;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_shr, l_sub, norm_l,
    round_word, shl, shr_r, sub,
};
use crate::itu::stl2009::mac_r;

/// `L_ENR`
const L_ENR: i16 = NB_SSF + 2;

/// `find_ener_decrease_fx`: the maximum energy ratio (Q10) between short subblocks when the energy
/// trails off after a spike. `pt_enr_ssf` is the energy buffer, `ind_delta_max` the index of the
/// beginning of the maximum energy search.
fn find_ener_decrease(ind_delta_max: i16, pt_enr_ssf: &[i32]) -> i16 {
    let mut j = ind_delta_max + 2;
    let end = j + L_ENR;
    let mut max_enr = l_add(pt_enr_ssf[j as usize], 0);
    j = add(j, 1);
    let mut flag = 0;
    for i in j..end {
        if l_sub(pt_enr_ssf[i as usize], max_enr) > 0 && flag == 0 {
            max_enr = l_add(pt_enr_ssf[i as usize], 0); // Q0
            j = add(j, 1);
        } else {
            flag = 1;
        }
    }

    let mut min_enr = l_add(max_enr, 0);
    for i in j..end {
        min_enr = min_enr.min(pt_enr_ssf[i as usize]);
    }
    min_enr = l_add(min_enr, 100_000);

    let exp0 = norm_l(min_enr);
    let wtmp0 = extract_h(l_shl(min_enr, exp0));
    let exp1 = sub(norm_l(max_enr), 1);
    let mut wtmp1 = extract_h(l_shl(max_enr, exp1));
    wtmp1 = div_s(wtmp1, wtmp0);

    shr_r(wtmp1, add(sub(exp1, exp0), 15 - 10)) // Q10
}

/// `find_uv_fx`: the coder type of the frame (`GENERIC`, `UNVOICED` or `VOICED`).
///
/// The energy of the speech is taken in short subblocks over `speech[speech_at - SSF ..]` (Q`q_new`)
/// to detect sudden energy increases (dE1) and decreases after a spike (dE2); together with the
/// spectral tilt `ee`, the voicing and the previous frames they select UC and VC coding. Also sets
/// the channel-aware mode (`rf_mode`) and updates the spike hysteresis and tilt memories.
#[allow(clippy::too_many_arguments)]
pub fn find_uv(
    st: &mut EncoderState,
    t_op_fr: &[i16],
    voicing_fr: &[i16],
    voicing: &[i16],
    speech: &[i16],
    speech_at: usize,
    local_vad: i16,
    ee: &[i32],
    corr_shift: i16,
    rel_e: i16,
    etot: i16,
    hp_e: &[i32],
    q_new: i16,
    flag_spitch: &mut i16,
    voicing_sm: i16,
    shift: i16,
    last_core_orig: i16,
) -> i16 {
    let nb_ssf = NB_SSF as usize;
    let mut enr_ssf = [0i32; 4 * NB_SSF as usize + 2];
    let q_in = sub(q_new, 1);

    // Detect sudden energy increases to catch voice and music temporal events (dE1)
    //  - find maximum energy per short subblocks (two subblock sets shifted by half the subblock
    //    length)
    //  - find maximum energy ratio between adjacent subblocks

    // Find maximum energy per short subblocks
    let mut pt_speech = speech_at - SSF as usize;
    let mut pt_enr_ssf = 2 * nb_ssf;
    for _ in 0..2 * (nb_ssf + 1) {
        emaximum(q_in, &speech[pt_speech..], SSF, &mut enr_ssf[pt_enr_ssf]);
        pt_speech += SSF as usize / 2;
        pt_enr_ssf += 1;
    }

    let mut d_e1: i32 = 0;
    let mut ind_delta_max: i16 = 0;
    pt_enr_ssf = 2 * nb_ssf;
    let mut pt_enr_ssf1 = pt_enr_ssf + 2;

    // Test on energy increase between adjacent sub-subframes
    for i in 0..2 * NB_SSF {
        // fac = *pt_enr_ssf1 / (*pt_enr_ssf + 1)
        let l_tmp0 = enr_ssf[pt_enr_ssf].max(1);
        let exp0 = norm_l(l_tmp0);
        let wtmp0 = extract_h(l_shl(l_tmp0, exp0));
        let exp1 = sub(norm_l(enr_ssf[pt_enr_ssf1]), 1);
        let wtmp1 = extract_h(l_shl(enr_ssf[pt_enr_ssf1], exp1));
        let fac = div_s(wtmp1, wtmp0);
        let fac_32 = l_shr(l_deposit_l(fac), add(sub(exp1, exp0), 15 - 13)); // fac32 in Q13

        if l_sub(fac_32, d_e1) > 0 {
            ind_delta_max = i;
        }
        d_e1 = d_e1.max(fac_32);
        pt_enr_ssf += 1;
        pt_enr_ssf1 += 1;
    }

    // Average spectral tilt, average voicing (normalized correlation)

    // mean_ee = 1/3 * (ee_old + ee[0] + ee[1]); the coefficients take the window position into
    // account
    let mut mean_ee = l_add(l_add(st.ee_old, ee[0]), ee[1]);
    mean_ee = mult_32_16(mean_ee, 10923); // Q6

    // mean_voi3 = 1/3 * (voicing[0] + voicing[1] + voicing[2])
    let mut l_tmp0 = l_mult(voicing[0], 10923);
    l_tmp0 = l_mac(l_tmp0, voicing[1], 10923);
    let mean_voi3 = mac_r(l_tmp0, voicing[2], 10923); // Q15

    // Total frame energy difference (dE3)
    let d_e3 = sub(etot, st.etot_last); // Q8

    // Energy decrease after spike (dE2): set different thresholds and conditions for NB and WB
    // input
    let mut d_e2_th: i32 = 30 << 10;
    let mut nb_cond = true;
    if sub(st.input_bwidth, NB) == 0 {
        d_e2_th = 21 << 10;
        if sub(add(mean_voi3, corr_shift), 22282) >= 0 {
            // (mean_voi3 + corr_shift) >= 0.68
            nb_cond = false;
        }
    }

    // calculate maximum energy decrease
    pt_enr_ssf = 2 * nb_ssf;
    if l_sub(d_e1, 30 << 13) > 0 && nb_cond {
        // > 30 Q13
        if sub(sub(shl(NB_SSF, 1), ind_delta_max), L_ENR) < 0 {
            st.old_ind_delta_max = ind_delta_max;
            copy32(&enr_ssf[pt_enr_ssf..], &mut st.old_enr_ssf, 2 * NB_SSF);
        } else {
            st.old_ind_delta_max = -1;
            let d_e2 = find_ener_decrease(ind_delta_max, &enr_ssf[pt_enr_ssf..]); // Q10
            if l_sub(i32::from(d_e2), d_e2_th) > 0 {
                st.spike_hyst = 0;
            }
        }
    } else {
        if st.old_ind_delta_max >= 0 {
            let old_enr_ssf = st.old_enr_ssf;
            copy32(&old_enr_ssf, &mut enr_ssf, 2 * NB_SSF);
            let d_e2 = find_ener_decrease(st.old_ind_delta_max, &enr_ssf);
            if l_sub(i32::from(d_e2), d_e2_th) > 0 {
                st.spike_hyst = 1;
            }
        }
        st.old_ind_delta_max = -1;
    }

    // Detection of voiced offsets (tmp_offset_flag)
    let mut tmp_offset_flag: i16 = 1;
    let (ee0_th, voi_th): (i16, i16);
    if sub(st.input_bwidth, NB) != 0 {
        ee0_th = 154; // 2.4 in Q6
        voi_th = 24248; // 0.74 Q15
    } else {
        ee0_th = 627; // 9.8 Q6
        voi_th = 24904; // 0.76 Q15
    }

    if sub(st.last_coder_type_raw, UNVOICED) == 0 // previous frame was unvoiced
        || (l_sub(ee[0], i32::from(ee0_th)) < 0
            && l_sub(hp_e[0], l_shl(i32::from(E_MIN_FX), q_new)) > 0 // energy is concentrated in high frequencies provided that some energy is present in HF
            && sub(add(voicing[0], corr_shift), voi_th) < 0)
    // normalized correlation is low
    {
        tmp_offset_flag = 0;
    }

    // Decision about UC

    // SC-VBR - set additional parameters and thresholds for SC-VBR
    let mut mean_voi3_offset: i16 = 0;
    let mut flag_low_rel_e: i16 = 0;
    let mut ee1_th: i16 = 608; // 9.5 Q6
    if st.opt_sc_vbr != 0 {
        ee1_th = 544; // 8.5 Q6

        // SC-VBR - determine the threshold on relative energy as a function of lp_noise
        let rel_e_thres: i16;
        if sub(st.input_bwidth, NB) != 0 {
            // relE_thres = 0.700 * lp_noise - 33.5 (lp_noise in Q8, constant Q8<<16)
            let mut l_tmp = l_mac(-562_036_736, 22938, st.lp_noise);
            if st.last_resort == 0 {
                // relE_thres = 0.650 * lp_noise - 33.5
                l_tmp = l_mac(-562_036_736, 21299, st.lp_noise);
            }
            rel_e_thres = round_word(l_tmp);
        } else {
            // relE_thres = 0.60 * lp_noise - 28.2 (lp_noise in Q8, constant Q8<<16)
            let l_tmp = l_mac(-473_117_491, 19661, st.lp_noise);
            rel_e_thres = round_word(l_tmp);
        }
        let rel_e_thres = rel_e_thres.max(-6400); // Q8

        // SC-VBR - set flag on low relative energy
        if sub(rel_e, rel_e_thres) < 0 {
            flag_low_rel_e = 1;
        }

        // SC-VBR - correction of voicing threshold for NB inputs (important only in noisy
        // conditions); vadnoise in Q8, constant Q0<<8
        if sub(st.input_bwidth, NB) == 0 && sub(st.vadnoise, 20 << 8) < 0 {
            mean_voi3_offset = 1638; // 0.05 Q15
        }
    }

    // make decision whether frame is unvoiced
    let e_min_th = l_shl(i32::from(E_MIN_FX), q_new);
    let mut coder_type = GENERIC;
    if sub(st.input_bwidth, NB) == 0 {
        if (sub(add(mean_voi3, corr_shift), add(22282, mean_voi3_offset)) < 0 // normalized correlation low
            && sub(add(voicing[2], corr_shift), 25887) < 0 // low on look-ahead - onset detection
            && l_sub(ee[0], 640) < 0
            && l_sub(hp_e[0], e_min_th) > 0 // energy concentrated in high frequencies provided that some energy is present in HF...
            && l_sub(ee[1], i32::from(ee1_th)) < 0
            && l_sub(hp_e[1], e_min_th) > 0 // ... biased towards look-ahead to detect onsets
            && tmp_offset_flag == 0 // take care of voiced offsets
            && st.music_hysteresis == 0 // ... and in segment after AUDIO frames
            && l_sub(d_e1, 237_568) <= 0 // avoid on sharp energy spikes
            && l_sub(st.old_d_e1, 237_568) <= 0 // + one frame hysteresis
            && st.spike_hyst < 0) // avoid after sharp energy spikes followed by decay (e.g. castanets)
            || flag_low_rel_e != 0
        // low relative frame energy (only for SC-VBR)
        {
            coder_type = UNVOICED;
        }
    } else if (sub(add(mean_voi3, corr_shift), add(22774, mean_voi3_offset)) < 0
        && sub(add(voicing[2], corr_shift), 25887) < 0
        && l_sub(ee[0], 397) < 0
        && l_sub(hp_e[0], e_min_th) > 0
        && l_sub(ee[1], 397) < 0
        && l_sub(hp_e[1], e_min_th) > 0
        && tmp_offset_flag == 0
        && st.music_hysteresis == 0
        && l_sub(d_e1, 245_760) <= 0
        && l_sub(st.old_d_e1, 245_760) <= 0
        && st.spike_hyst < 0)
        || (flag_low_rel_e != 0 && l_sub(st.old_d_e1, 245_760) <= 0)
    {
        coder_type = UNVOICED;
    }

    // Decision about VC
    st.set_ppp_generic = 0;
    if sub(local_vad, 1) == 0
        && sub(coder_type, GENERIC) == 0
        && sub(last_core_orig, AMR_WB_CORE) != 0
    {
        let dpit1 = abs_s(sub(t_op_fr[1], t_op_fr[0]));
        let dpit2 = abs_s(sub(t_op_fr[2], t_op_fr[1]));
        let dpit3 = abs_s(sub(t_op_fr[3], t_op_fr[2]));

        if sub(voicing_fr[0], 19825) > 0 // normalized correlation high in 1st sf.
            && sub(voicing_fr[1], 19825) > 0
            && sub(voicing_fr[2], 19825) > 0
            && sub(voicing_fr[3], 19825) > 0
            && l_sub(mean_ee, 256) > 0 // energy concentrated in low frequencies
            && sub(dpit1, 3 << 6) < 0
            && sub(dpit2, 3 << 6) < 0
            && sub(dpit3, 3 << 6) < 0
        {
            coder_type = VOICED;
        } else if st.opt_sc_vbr != 0
            && sub(st.input_bwidth, NB) == 0
            && sub(st.vadnoise, 20 << 8) < 0
            && sub(voicing_fr[0], 8192) > 0
            && sub(voicing_fr[1], 8192) > 0
            && sub(voicing_fr[2], 8192) > 0
            && sub(voicing_fr[3], 8192) > 0
            && l_sub(mean_ee, 64) > 0
            && sub(dpit1, 5 << 6) < 0
            && sub(dpit2, 5 << 6) < 0
            && sub(dpit3, 5 << 6) < 0
        {
            st.set_ppp_generic = 1;
            coder_type = VOICED;
        }

        // set VOICED mode for frames with very stable pitch and high correlation and avoid to
        // switch to AUDIO/MUSIC later
        let voicing_m = mac_r(
            l_mac(
                l_mac(l_mult(voicing_fr[3], 8192), voicing_fr[2], 8192),
                voicing_fr[1],
                8192,
            ),
            voicing_fr[0],
            8192,
        );

        if *flag_spitch != 0
            || (sub(dpit1, 3 << 6) <= 0
                && sub(dpit2, 3 << 6) <= 0
                && sub(dpit3, 3 << 6) <= 0
                && sub(voicing_m, 31130) > 0
                && sub(voicing_sm, 31785) > 0)
        {
            coder_type = VOICED;
            *flag_spitch = 1;
        }
    }

    // Channel-aware mode - set RF mode and total bitrate
    st.rf_mode = st.opt_rf_on;
    if sub(coder_type, GENERIC) == 0
        && sub(voicing_fr[0], 6554) < 0 // normalized correlation low in 1st sf.
        && sub(voicing_fr[1], 6554) < 0
        && sub(voicing_fr[2], 6554) < 0
        && sub(voicing_fr[3], 6554) < 0
        && sub(st.vadnoise, 25 << 8) > 0
    // when speech is clean
    {
        st.rf_mode = 0;

        // Current frame cannot be compressed to pack the partial redundancy
        if st.rf_mode != st.opt_rf_on {
            let (bwidth, total_brate) = (st.bwidth, st.total_brate);
            core_coder_mode_switch(st, bwidth, total_brate, shift);
        }
    }

    // Updates

    // update spike hysteresis parameters
    if st.spike_hyst >= 0 && sub(st.spike_hyst, 2) < 0 {
        st.spike_hyst = add(st.spike_hyst, 1);
    }

    // reset spike hysteresis
    if sub(st.spike_hyst, 1) > 0
        && (sub(d_e3, 5 << 8) > 0 // energy increases
            || (sub(rel_e, -3328) > 0 && sub(add(mean_voi3, corr_shift), 22774) > 0))
    // normalized correlation is high
    {
        st.spike_hyst = -1;
    }

    // update tilt parameters
    st.ee_old = ee[1];
    st.old_d_e1 = d_e1;

    // save the raw coder_type for various modules later in the codec (e.g. UNVOICED is lost at
    // higher rates)
    st.coder_type_raw = coder_type;

    coder_type
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_energy_decrease_after_a_spike_is_the_ratio_to_the_trailing_minimum() {
        // a spike of 1e8 followed by a flat 1e6 tail: ratio ~ 1e8 / (1e6 + 1e5) = 90.9 in Q10
        let mut buffer = [1_000_000i32; 24];
        buffer[3] = 100_000_000;
        buffer[2] = 100_000_000;
        let ratio = find_ener_decrease(0, &buffer);
        assert!(
            (90 * 1024..92 * 1024).contains(&i32::from(ratio)) || ratio == i16::MAX,
            "{ratio}"
        );
    }

    #[test]
    fn a_silent_frame_with_a_clean_low_voicing_is_not_voiced() {
        let mut st = Box::new(EncoderState::zeroed());
        st.old_ind_delta_max = -1;
        st.spike_hyst = -1;
        let speech = [0i16; 400];
        let mut flag_spitch = 0;
        let coder_type = find_uv(
            &mut st,
            &[0; 4],
            &[0; 4],
            &[0; 3],
            &speech,
            64,
            0,
            &[0; 2],
            0,
            0,
            0,
            &[0; 2],
            0,
            &mut flag_spitch,
            0,
            0,
            0,
        );
        assert_ne!(coder_type, VOICED);
        assert_eq!(st.coder_type_raw, coder_type);
    }
}
