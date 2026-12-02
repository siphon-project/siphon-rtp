//! TS 26.442 `lib_enc/SNR_calc.c`: the signal-to-noise measures of the CLDFB-domain VAD: the
//! long-time frequency-domain SNR (`lf_snr`), the long-time time-domain SNR (`lt_snr`), the
//! per-frame frequency (`snr`) and time (`tsnr`) domain SNRs, their flux and the decision
//! threshold.

// Index loops mirror the reference's `for (i = ...)` over several arrays at once.
#![allow(clippy::needless_range_loop)]

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{CLDFBVAD_NB_ID, CLDFBVAD_SWB_ID, CLDFBVAD_WB_ID, PRE_SNR_NUM};
use crate::evs::com::basop_util::limit_scale32;
use crate::evs::enc::state::TCldfbVadState;
use crate::evs::enc::subband_fft::ffr_get_sf_word32;
use crate::evs::enc::vad_basop::{vad_l_add, vad_l_div, vad_log2};
use crate::evs::rom::{BAND_MUL, COMVAD_INIT_SNR_DELTA, MAX_LF_SNR_TAB, SNR_SUB_BAND_NUM};
use crate::itu::basic_ops::{add, l_add, l_negate, l_shl, l_shr, l_sub, norm_l, sub};

/// `calc_lf_snr`: the long-time frequency-domain SNR `lf_snr` (Q25) from the mean SNR of the
/// active and non-active frames, and its smoothing `lf_snr_smooth`.
pub fn calc_lf_snr(
    lf_snr_smooth: &mut i32,
    lf_snr: &mut i32,
    l_speech_snr: i32,
    l_speech_snr_count: i32,
    l_silence_snr: i32,
    l_silence_snr_count: i32,
    fg_energy_count: i16,
    bg_energy_count: i16,
    bw_index: i16,
) {
    let mut q_divout = 0i16;
    let mut q_divout1 = 0i16;

    let div1 = vad_l_div(l_speech_snr, l_speech_snr_count, 16, 0, &mut q_divout);
    let div2 = vad_l_div(l_silence_snr, l_silence_snr_count, 16, 0, &mut q_divout1);
    let mut l_snr = vad_l_add(div1, q_divout, l_negate(div2), q_divout1, &mut q_divout);

    *lf_snr_smooth = mpy_32_16_1(*lf_snr_smooth, 29490); // 0.9 Q15
    let tmp = mpy_32_16_1(l_snr, 26214);
    *lf_snr_smooth = vad_l_add(*lf_snr_smooth, 25, tmp, add(3, q_divout), &mut q_divout1);
    *lf_snr_smooth = l_shr(*lf_snr_smooth, sub(q_divout1, 25));
    l_snr = l_shr(l_snr, sub(q_divout, 25));

    if sub(bg_energy_count, 56) < 0 || sub(fg_energy_count, 56) < 0 {
        l_snr = l_add(0, 161_061_275); // 4.8 Q25
    }

    l_snr = mpy_32_16_1(l_snr, 3932); // 0.12 Q15
    l_snr = l_sub(l_snr, 12_079_595); // 0.36 Q25

    l_snr = l_snr.max(0);
    l_snr = l_snr.min(MAX_LF_SNR_TAB[bw_index as usize]);

    *lf_snr = l_snr;
}

/// `calc_lt_snr`: the long-time time-domain SNR from the foreground and background energy sums.
/// `lt_snr_org_fp` receives the unadjusted value, `lt_snr_fp` the one adjusted for the
/// bandwidth, the spectral centre and the warm-up. May raise `st.bg_energy_scale` when the
/// background energy is zero.
pub fn calc_lt_snr(
    st: &mut TCldfbVadState,
    lt_snr_org_fp: &mut i32,
    lt_snr_fp: &mut i32,
    fg_energy: i32,
    fg_energy_count: i16,
    bg_energy: i32,
    bg_energy_count: i16,
    bw_index: i16,
    lt_noise_sp_center0: i16,
) {
    let mut q_div1 = 0i16;
    let mut q_div2 = 0i16;
    let mut q_divout = 0i16;
    let mut q_divout1 = 0i16;

    let mut tmp_lt_noise_sp_center = sub(lt_noise_sp_center0, 1432); // 1.4 Q10
    if sub(tmp_lt_noise_sp_center, 818) > 0 {
        tmp_lt_noise_sp_center = 818; // 0.8 Q10
    }

    if tmp_lt_noise_sp_center < 0 {
        tmp_lt_noise_sp_center = 0;
    }

    let mut div1 = mpy_32_16_1(fg_energy, bg_energy_count);
    div1 = vad_l_add(div1, st.fg_energy_scale, 1, 126, &mut q_div1);
    let mut div2 = mpy_32_16_1(bg_energy, fg_energy_count);
    div2 = vad_l_add(div2, st.bg_energy_scale, 1, 126, &mut q_div2);
    if div2 == 0 {
        // div2 == 0, may occur for > 30000 frames of all-zero input
        div2 = 1;
        if div1 != 0 {
            st.bg_energy_scale = add(st.fg_energy_scale, 50);
        }
    }
    div2 = vad_l_div(div1, div2, q_div1, q_div2, &mut q_divout);
    let mut lt_snr_org = vad_log2(div2, q_divout);
    lt_snr_org = mpy_32_16_1(lt_snr_org, 9864);
    let mut lt_snr = l_add(0, lt_snr_org);
    *lt_snr_org_fp = lt_snr;

    if sub(bg_energy_count, 56) < 0 || sub(fg_energy_count, 56) < 0 {
        lt_snr = l_add(0, 70_464_302); // 2.1 Q25
    }

    if sub(bw_index, CLDFBVAD_NB_ID) == 0 || sub(bw_index, CLDFBVAD_WB_ID) == 0 {
        // the reference has one branch each for NB and WB, with the same body
        lt_snr = l_sub(l_shr(lt_snr, 1), 25_165_823); // 0.75 Q25
    } else {
        lt_snr = mpy_32_16_1(lt_snr, 15073); // 0.46 Q15
        lt_snr = l_sub(lt_snr, 23_152_557); // 0.69 Q25
    }

    let mut tmp = mpy_32_16_1(lt_snr, 13107); // 0.4 Q15

    tmp = l_add(l_shr(tmp, 1), -26214);

    tmp = mpy_32_16_1(tmp, 13107); // 0.4 Q15
    tmp = mpy_32_16_1(tmp, tmp_lt_noise_sp_center);
    lt_snr = vad_l_add(lt_snr, 25, tmp, 19, &mut q_divout1);
    lt_snr = l_shr(lt_snr, sub(q_divout1, 25));

    lt_snr = lt_snr.max(0);

    if l_sub(lt_snr, 67_108_862) > 0 {
        // 2.0 Q25
        lt_snr = l_add(0, 67_108_862);
    }

    *lt_snr_fp = lt_snr;
}

/// `calc_snr_flux`: store the time-domain SNR `tsnr` (limited to 2.6) in `pre_snr[0]`, return
/// the mean of the 32 stored values as `snr_flux_fp` and shift the history by one.
pub fn calc_snr_flux(tsnr: i32, pre_snr: &mut [i32], snr_flux_fp: &mut i32) {
    // save a new time-domain SNR to pre_snr[0]
    if l_sub(l_shr(tsnr, 1), 43_620_759) < 0 && tsnr > 0 {
        // 2.6f/2.0f Q25
        pre_snr[0] = tsnr;
    } else if tsnr <= 0 {
        pre_snr[0] = 0;
    } else {
        pre_snr[0] = 87_241_517; // 2.6 Q25
    }

    // calculate snr_flux
    let mut snr_flux = l_add(0, 0);
    let s16_max_coef_norm = sub(ffr_get_sf_word32(pre_snr, 32), 5);
    for value in pre_snr.iter().take(32) {
        let tmp = l_shl(*value, s16_max_coef_norm);
        snr_flux = l_add(snr_flux, tmp);
    }
    snr_flux = l_shr(snr_flux, add(s16_max_coef_norm, 5));
    *snr_flux_fp = snr_flux;

    // update the tsnr storage pre_snr
    for i in (1..PRE_SNR_NUM as usize).rev() {
        pre_snr[i] = pre_snr[i - 1];
    }
}

/// `snr_calc`: the frequency-domain SNR `snr` (mean log ratio of the subband energies to the
/// background) and the time-domain SNR `tsnr` (log ratio of the frame energy to the background).
/// `sacle_sbpower` is the Q of `frame_energy`.
pub fn snr_calc(
    st: &TCldfbVadState,
    sacle_sbpower: i16,
    snr: &mut i32,
    tsnr: &mut i32,
    frame_energy: i32,
    bandwith: i32,
) {
    const CONSTFIX: i32 = 1_759_218_560;

    let mut tmp_add_q1 = 0i16;
    let mut tmp_add_q2 = 0i16;
    let mut q_divout = 0i16;
    let mut snr_tmpidx = [0i32; 12];

    let band_index = (bandwith - i32::from(CLDFBVAD_NB_ID)) as usize;
    let snr_sb_num = i32::from(SNR_SUB_BAND_NUM[band_index]);
    let t_bg_energy = l_add(0, st.t_bg_energy);

    let mut snr_tmp = 0i32;
    for i in 0..snr_sb_num as usize {
        let div1 = vad_l_add(
            st.frame_sb_energy[i],
            st.frame_sb_energy_scale,
            CONSTFIX,
            44,
            &mut tmp_add_q1,
        );
        let div2 = vad_l_add(
            st.sb_bg_energy[i],
            st.sb_bg_energy_scale,
            CONSTFIX,
            44,
            &mut tmp_add_q2,
        );
        let mut tmp = vad_l_div(div1, div2, tmp_add_q1, tmp_add_q2, &mut q_divout);
        tmp = vad_log2(tmp, q_divout);

        if l_sub(tmp, -3_355_443) > 0 {
            // -0.10 Q25
            snr_tmpidx[i] = tmp;
        }
    }

    let s16_max_coef_norm = sub(ffr_get_sf_word32(&snr_tmpidx, snr_sb_num as i16), 4);
    for value in snr_tmpidx.iter().take(snr_sb_num as usize) {
        let tmpspec_amp = l_shl(*value, s16_max_coef_norm);
        snr_tmp = l_add(snr_tmp, tmpspec_amp);
    }
    snr_tmp = snr_tmp.max(0);
    snr_tmp = mpy_32_16_1(snr_tmp, BAND_MUL[band_index]);
    *snr = l_shr(snr_tmp, s16_max_coef_norm);

    if bandwith == i32::from(CLDFBVAD_SWB_ID) {
        let tmpsb_eg;
        let constff;
        let mut minscale2;
        if t_bg_energy != 0 {
            let minscale = norm_l(t_bg_energy);
            minscale2 = sub(add(minscale, st.scale_t_bg_energy).min(31), 1);
            tmpsb_eg = l_shr(t_bg_energy, sub(st.scale_t_bg_energy, minscale2));
            constff = l_shr(1, sub(31, minscale2));
        } else {
            tmpsb_eg = l_add(0, 0);
            constff = l_add(0, 1);
            minscale2 = 31;
        }
        let div2 = l_add(tmpsb_eg, constff);
        let mut tmp = vad_l_div(frame_energy, div2, sacle_sbpower, minscale2, &mut q_divout);
        if tmp != 0 {
            let minscale = norm_l(tmp);
            minscale2 = sub(add(minscale, q_divout).min(31), 1);
            let tmpsb_eg = l_shr(tmp, limit_scale32(sub(q_divout, minscale2)));
            let constff = l_shr(1, sub(31, minscale2));
            tmp = l_add(tmpsb_eg, constff);
        } else {
            tmp = l_add(0, 1);
            minscale2 = 31;
        }
        *tsnr = vad_log2(tmp, minscale2);
        *tsnr = l_add(*tsnr, mpy_32_16_1(*tsnr, 6226)); // *tsnr *= 1.2
    } else {
        let tmpframe_eg;
        let mut constff;
        let minscale1;
        if frame_energy != 0 {
            let minscale = norm_l(frame_energy);
            minscale1 = sub(add(minscale, sacle_sbpower).min(44), 1);
            tmpframe_eg = l_shr(frame_energy, sub(sacle_sbpower, minscale1));
            constff = l_shr(CONSTFIX, sub(44, minscale1));
        } else {
            tmpframe_eg = l_add(0, 0);
            constff = l_add(0, CONSTFIX);
            minscale1 = 44;
        }
        let div1 = l_add(tmpframe_eg, constff);
        let tmpsb_eg;
        let minscale2;
        if t_bg_energy != 0 {
            let minscale = norm_l(t_bg_energy);
            minscale2 = sub(add(minscale, st.scale_t_bg_energy).min(44), 1);
            tmpsb_eg = l_shr(t_bg_energy, sub(st.scale_t_bg_energy, minscale2));
            constff = l_shr(CONSTFIX, sub(44, minscale2));
        } else {
            tmpsb_eg = l_add(0, 0);
            constff = l_add(0, CONSTFIX);
            minscale2 = 44;
        }
        let div2 = l_add(tmpsb_eg, constff);
        let tmp = vad_l_div(div1, div2, minscale1, minscale2, &mut q_divout);
        *tsnr = vad_log2(tmp, q_divout);
    }
}

/// `construct_snr_thresh`: the SNR threshold of the VAD decision: the long-time SNR plus a
/// bandwidth dependent delta chosen by the spectral centre, the run of speech/noise frames and
/// the SNR flux. Q25.
#[must_use]
pub fn construct_snr_thresh(
    sp_center: &[i16],
    snr_flux: i32,
    lt_snr: i32,
    l_snr: i32,
    continuous_speech_num: i32,
    continuous_noise_num: i16,
    fg_energy_est_start: i32,
    bw_index: i16,
) -> i32 {
    let mut snr_delta = l_add(COMVAD_INIT_SNR_DELTA[bw_index as usize], 0);
    let bw_snr = l_add(lt_snr, 0);

    let test_l_snr = l_add(lt_snr, 0);
    if sub(bw_index, CLDFBVAD_SWB_ID) == 0 {
        if sub(sp_center[3], 2864) > 0 {
            // 2.80 Q10
            snr_delta = l_add(snr_delta, 0);
        } else if sub(sp_center[2], 2660) > 0 {
            // 2.6 Q10
            snr_delta = l_add(snr_delta, 1_006_633); // 0.03 Q25
        } else if sub(sp_center[2], 1637) > 0 {
            // 1.6 Q10
            snr_delta = l_add(snr_delta, 1_677_722); // 0.05 Q25
        } else if sub(sp_center[3], 1432) > 0 {
            // 1.4 Q10
            snr_delta = l_add(snr_delta, 3_355_443); // 0.10 Q25
        } else {
            snr_delta = l_add(snr_delta, 13_421_773); // 0.40 Q25
        }

        let mut tmp = mpy_32_16_1(l_snr, 3277); // 0.1 Q15
        tmp = l_add(tmp, 20_132_659); // 0.6 Q25

        if l_sub(continuous_speech_num, 8) > 0 && l_sub(fg_energy_est_start, 1) == 0 {
            snr_delta = l_sub(snr_delta, 6_710_886); // 0.2 Q25
        } else if sub(continuous_noise_num, 12) > 0 && l_sub(snr_flux, tmp) > 0 {
            snr_delta = l_add(snr_delta, 3_355_443); // 0.10 Q25
        } else if sub(continuous_noise_num, 24) > 0 {
            snr_delta = l_add(snr_delta, 6_710_886); // 0.2 Q25
        } else if sub(continuous_noise_num, 4) > 0 {
            snr_delta = l_add(snr_delta, 3_355_443); // 0.10 Q25
        }
    } else if sub(bw_index, CLDFBVAD_WB_ID) == 0 {
        if sub(sp_center[3], 2864) > 0 {
            // 2.80 Q10
            snr_delta = l_add(snr_delta, 0);
        } else if sub(sp_center[2], 2660) > 0 {
            // 2.6 Q10
            snr_delta = l_add(snr_delta, 1_006_633); // 0.03 Q25
        } else if sub(sp_center[2], 1637) > 0 {
            // 1.6 Q10
            snr_delta = l_add(snr_delta, 1_677_722); // 0.05 Q25
        } else if sub(sp_center[3], 1432) > 0 {
            // 1.4 Q10
            snr_delta = l_add(snr_delta, 3_355_443); // 0.10 Q25
        } else {
            snr_delta = l_add(snr_delta, 10_066_330); // 0.30 Q25
        }

        let mut tmp = mpy_32_16_1(bw_snr, 3277); // 0.1 Q15
        tmp = l_add(tmp, 20_132_659); // 0.6 Q25

        if l_sub(continuous_speech_num, 8) > 0 && l_sub(fg_energy_est_start, 1) == 0 {
            snr_delta = l_sub(snr_delta, 3_355_443); // 0.10 Q25
        } else if sub(continuous_noise_num, 12) > 0 && l_sub(snr_flux, tmp) > 0 {
            snr_delta = l_add(snr_delta, 3_355_443); // 0.10 Q25
        } else if sub(continuous_noise_num, 24) > 0 {
            snr_delta = l_add(snr_delta, 6_710_886); // 0.20 Q25
        } else if sub(continuous_noise_num, 4) > 0 {
            snr_delta = l_add(snr_delta, 3_355_443); // 0.10 Q25
        }
    } else if sub(bw_index, CLDFBVAD_NB_ID) == 0 {
        if sub(sp_center[3], 3069) > 0 {
            // 3.0 Q10
            snr_delta = l_add(snr_delta, 0);
        } else if sub(sp_center[2], 2660) > 0 {
            // 2.6 Q10
            snr_delta = l_add(snr_delta, 671_089); // 0.02 Q25
        } else if sub(sp_center[2], 1637) > 0 {
            // 1.6 Q10
            snr_delta = l_add(snr_delta, 1_342_177); // 0.04 Q25
        } else if sub(sp_center[2], 1494) > 0 {
            // 1.46 Q10
            snr_delta = l_add(snr_delta, 3_355_443); // 0.10 Q25
        } else {
            snr_delta = l_add(snr_delta, 6_039_798); // 0.18 Q25
        }

        let tmp = mpy_32_16_1(l_snr, 3277); // 0.1 Q15
        let div1 = l_add(tmp, 6_710_886); // 0.2 Q25
        let div2 = l_add(tmp, 20_132_659); // 0.6 Q25

        if l_sub(continuous_speech_num, 80) > 0
            && l_sub(fg_energy_est_start, 1) == 0
            && sub(sp_center[0], 1432) > 0
        {
            // 1.4 Q10
            snr_delta = l_sub(snr_delta, 10_737_418); // 0.32 Q25
        } else if l_sub(continuous_speech_num, 8) > 0
            && l_sub(fg_energy_est_start, 1) == 0
            && l_sub(snr_flux, div1) > 0
        {
            snr_delta = l_sub(snr_delta, 3_355_443); // 0.10 Q25
        } else if sub(continuous_noise_num, 12) > 0 && l_sub(snr_flux, div2) > 0 {
            snr_delta = l_add(snr_delta, 3_355_443); // 0.10 Q25
        } else if sub(continuous_noise_num, 24) > 0 {
            snr_delta = l_add(snr_delta, 6_710_886); // 0.2 Q25
        }
    } else {
        snr_delta = l_add(33_554_431, 0); // 1.0 Q25
    }
    l_add(snr_delta, test_l_snr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snr_flux_stores_the_limited_tsnr_and_shifts_the_history() {
        let mut pre_snr = [0i32; 32];
        let mut flux = 0;
        calc_snr_flux(i32::MAX, &mut pre_snr, &mut flux);
        // limited to 2.6 in Q25, then shifted into slot 1
        assert_eq!(pre_snr[1], 87_241_517);
        assert_eq!(pre_snr[0], 87_241_517);
        assert!(flux > 0);
        calc_snr_flux(-5, &mut pre_snr, &mut flux);
        assert_eq!(pre_snr[0], 0);
        assert_eq!(pre_snr[1], 0);
        assert_eq!(pre_snr[2], 87_241_517);
    }

    #[test]
    fn the_threshold_is_the_long_time_snr_plus_the_widest_delta_for_an_unknown_bandwidth() {
        let sp_center = [0i16; 4];
        assert_eq!(
            construct_snr_thresh(&sp_center, 0, 1000, 0, 0, 0, 0, 0),
            33_554_431 + 1000
        );
    }

    #[test]
    fn a_long_speech_run_lowers_the_wideband_threshold() {
        let sp_center = [0i16, 0, 3000, 3000];
        let loud = construct_snr_thresh(&sp_center, 0, 0, 0, 20, 0, 1, 2);
        let quiet = construct_snr_thresh(&sp_center, 0, 0, 0, 0, 0, 0, 2);
        assert_eq!(quiet - loud, 3_355_443);
    }

    #[test]
    fn the_lf_snr_is_limited_by_the_bandwidth_table() {
        let mut smooth = 0;
        let mut lf_snr = 0;
        // warm-up (fewer than 56 frames) forces 4.8 Q25, scaled to 0.12 * 4.8 - 0.36 = 0.216 Q25
        calc_lf_snr(&mut smooth, &mut lf_snr, 327_675, 1, 32768, 1, 16, 16, 2);
        assert_eq!(lf_snr, 7_246_971);
        assert!(lf_snr <= MAX_LF_SNR_TAB[2]);
        // frames of history lift the limit: the table caps the result
        let mut capped = 0;
        calc_lf_snr(&mut smooth, &mut capped, i32::MAX, 1, 0, 1, 100, 100, 2);
        assert_eq!(capped, MAX_LF_SNR_TAB[2]);
    }
}
