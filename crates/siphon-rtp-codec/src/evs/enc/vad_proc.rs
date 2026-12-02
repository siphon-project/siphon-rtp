//! TS 26.442 `lib_enc/vad_proc.c`: the CLDFB-domain voice activity detector (initialisation).

// Index loops mirror the reference's `for (i = ...)` over several arrays at once.
#![allow(clippy::needless_range_loop)]

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    BG_ENG_NUM, LT_BG_HIGHF_ENG_Q, PRE_SNR_NUM, PRE_SPEC_DIF_NUM, SPEC_AMP_NUM, SP_CENTER_NUM,
    STABLE_NUM,
};
use crate::evs::enc::comvad_decision::comvad_decision;
use crate::evs::enc::energy::{background_update, est_energy};
use crate::evs::enc::frame_spec_dif_cor_rate::frame_spec_dif_cor_rate;
use crate::evs::enc::ltd_stable::ltd_stable;
use crate::evs::enc::snr_calc::{calc_lf_snr, calc_lt_snr, calc_snr_flux, snr_calc};
use crate::evs::enc::spec_center::spec_center;
use crate::evs::enc::spec_flatness::spec_flatness;
use crate::evs::enc::state::TCldfbVadState;
use crate::evs::enc::subband_fft::{subband_fft, CldfbSlots};
use crate::evs::enc::update_decision::{bg_music_decision, update_decision};
use crate::evs::enc::vad_basop::vad_l_add;
use crate::itu::basic_ops::{add, l_add, l_shr, sub};

/// `vad_init`: reset the detector. The reference returns -1 for a NULL state and 0 otherwise; a
/// reference cannot be NULL, so this always returns 0.
pub fn vad_init(vad_state: &mut TCldfbVadState) -> i16 {
    vad_state.frameloop = 0;
    vad_state.continuous_noise_num = 0;
    vad_state.continuous_speech_num = 0;
    vad_state.continuous_speech_num2 = 0;
    vad_state.fg_energy_est_start = 0;
    vad_state.speech_flag = 0;
    vad_state.frame_sb_energy_scale = 0;
    vad_state.update_num_with_snr = 0;
    vad_state.update_count = 0;
    vad_state.warm_hang_num = 0;
    vad_state.smooth_spec_amp[..SPEC_AMP_NUM as usize].fill(0);
    vad_state.pre_snr[..PRE_SNR_NUM as usize].fill(0);
    vad_state.frame_sb_energy[..BG_ENG_NUM as usize].fill(0);
    vad_state.sfm[0] = 28835; // 0.88 Q15
    vad_state.sfm[1] = 30146; // 0.92 Q15
    vad_state.sfm[2] = 30146; // 0.92 Q15
    vad_state.l_silence_snr_count = 1;
    vad_state.l_speech_snr_count = 1;
    vad_state.lt_snr_org = 33_554_432;
    vad_state.lf_snr_smooth = 167_772_155; // 5.0 Q25
    vad_state.fg_energy = 1_073_741_824;
    vad_state.fg_energy_scale = 41;
    vad_state.bg_energy = 1_073_741_824;
    vad_state.bg_energy_scale = 57;
    vad_state.lt_noise_sp_center_diff_counter = 4;
    vad_state.t_bg_energy = 1_374_389_535;
    vad_state.scale_t_bg_energy = 37;
    vad_state.t_bg_energy_sum.s16_exp = 37;
    vad_state.t_bg_energy_sum.s32_mantissa = 1_374_389_535;
    vad_state.tbg_energy_count = 1;
    vad_state.fg_energy_count = 16;
    vad_state.bg_energy_count = 16;
    vad_state.bg_update_count = 0;
    vad_state.frame_energy_smooth = 1_073_741_824;
    vad_state.frame_energy_smooth_scale = 30;
    vad_state.q_frames_power_32 = 31;
    vad_state.lt_bg_highf_eng = 131_070; // 2.0 Q16
    vad_state.lt_noise_sp_center0 = 1841; // 0.4 Q10
    vad_state.lt_noise_sp_center3 = 2046; // 0.4 Q10
    vad_state.music_background_rate = 15073; // 0.46 Q15
    vad_state.tonality_rate3 = 15073; // 0.46 Q15
    vad_state.lt_noise_sp_center_diff_sum = 409; // 0.4 Q10
    vad_state.l_silence_snr = 32768; // 0.5 Q16
    vad_state.l_speech_snr = 327_675; // 5.0 Q16
    vad_state.sp_center[..SP_CENTER_NUM as usize].fill(1228); // 1.2 Q10
    vad_state.ltd_stable_rate[..STABLE_NUM as usize].fill(2294); // 0.07 Q15
    vad_state.sb_bg_energy[..BG_ENG_NUM as usize].fill(1_374_389_535);
    vad_state.sb_bg_energy_scale = 37;
    vad_state.f_tonality_rate[0] = 7864; // 0.48 Q14
    vad_state.f_tonality_rate[1] = 7864;
    vad_state.f_tonality_rate[2] = 7864;
    vad_state.pre_spec_low_dif[..PRE_SPEC_DIF_NUM as usize].fill(4095);
    vad_state.scale_spec_low_dif = 12;
    vad_state.frames_power_32[..56].fill(0);
    0
}

/// `UpdateState`: after the decision, smooth the frame energy, track the high-frequency
/// background energy while inactive, update the background model and the run counters.
/// `vad_flag` is the decision before the warm-up hangover, `sacle_sbpower` the Q of
/// `frame_energy`, `hb_power_q` that of `hb_power`.
pub fn update_state(
    vad_state: &mut TCldfbVadState,
    vad_flag: i16,
    frame_energy: i32,
    sacle_sbpower: i16,
    update_flag: i32,
    music_backgound_f: i16,
    hb_power: i32,
    hb_power_q: i16,
    snr: i32,
) {
    let mut lt_bg_energy_scal = 0i16;

    let tmp = mpy_32_16_1(vad_state.frame_energy_smooth, 31129); // 0.95 Q15
    let tmp2 = mpy_32_16_1(frame_energy, 26214);
    vad_state.frame_energy_smooth = vad_l_add(
        tmp,
        vad_state.frame_energy_smooth_scale,
        tmp2,
        add(4, sacle_sbpower),
        &mut lt_bg_energy_scal,
    );
    vad_state.frame_energy_smooth_scale = lt_bg_energy_scal;

    if vad_flag == 0 {
        vad_state.lt_bg_highf_eng = l_add(
            mpy_32_16_1(vad_state.lt_bg_highf_eng, 31130),
            l_shr(
                mpy_32_16_1(hb_power, 1638),
                sub(hb_power_q, LT_BG_HIGHF_ENG_Q),
            ),
        );
    }

    if sub(vad_state.frameloop, 1000) < 0 {
        vad_state.frameloop = add(vad_state.frameloop, 1);
    }

    background_update(
        vad_state,
        sacle_sbpower,
        frame_energy,
        update_flag,
        music_backgound_f,
        snr,
    );
    if vad_flag == 0 {
        vad_state.continuous_speech_num2 = 0;
        if sub(vad_state.continuous_noise_num, 10) > 0 {
            vad_state.continuous_speech_num = 0;
        } else if i32::from(vad_state.continuous_speech_num) - 9 > 0 {
            // L_sub(continuous_speech_num, 9) > 0; a 16-bit value cannot saturate it
            vad_state.continuous_speech_num = 9;
        }
        vad_state.continuous_noise_num = add(vad_state.continuous_noise_num, 1);

        if sub(vad_state.continuous_noise_num, 2048) > 0 {
            vad_state.continuous_noise_num = 2048;
        }
    } else {
        vad_state.continuous_noise_num = 0;

        vad_state.continuous_speech_num2 = add(vad_state.continuous_speech_num2, 1);
        vad_state.continuous_speech_num = add(vad_state.continuous_speech_num, 1);
        if sub(vad_state.continuous_speech_num, 2048) > 0 {
            vad_state.continuous_speech_num = 2048;
        }

        if sub(vad_state.continuous_speech_num2, 2048) > 0 {
            vad_state.continuous_speech_num2 = 2048;
        }
    }
}

/// `vad_proc`: the CLDFB-domain voice activity decision for one frame. `real_buffer` and
/// `imag_buffer` are the CLDFB of the frame (exponent `ri_buffer_exp`), `ener_buffer` the energy
/// per CLDFB band (exponent `ener_buffer_exp`), `num_bands` the CLDFB width (selects the
/// bandwidth), `vada_flag` the primary VAD's decision. Returns the decision; `cldfb_addition`
/// receives the hangover harmonisation amount.
pub fn vad_proc(
    vad_st: &mut TCldfbVadState,
    real_buffer: &CldfbSlots,
    imag_buffer: &CldfbSlots,
    ri_buffer_exp: i16,
    cldfb_addition: &mut i16,
    ener_buffer: &[i32],
    ener_buffer_exp: i16,
    num_bands: i16,
    vada_flag: i16,
) -> i16 {
    let mut spec_amp = [0i32; 120];
    let mut sb_power_q = 0i16;
    let mut frame_energy2_q = 0i16;
    let mut hb_power_q = 0i16;
    let mut frame_energy_q = 0i16;
    let mut frame_energy2 = 0i32;
    let mut hb_power = 0i32;
    let mut frame_energy = 0i32;
    let mut snr_flux = 0i32;
    let mut lt_snr_org = 0i32;
    let mut lt_snr = 0i32;
    let mut lf_snr = 0i32;
    let mut snr = 0i32;
    let mut tsnr = 0i32;

    let bandwidth: i16 = if sub(num_bands, 20) < 0 {
        1
    } else if sub(num_bands, 40) < 0 {
        2
    } else {
        3
    };

    vad_st.bw_index = bandwidth;

    let mut q_cldfb = sub(31, ri_buffer_exp);

    q_cldfb = sub(q_cldfb, 16);

    est_energy(
        ener_buffer,
        ener_buffer_exp,
        &mut vad_st.frame_sb_energy,
        &mut frame_energy2,
        &mut hb_power,
        &mut frame_energy,
        &mut sb_power_q,
        &mut frame_energy2_q,
        &mut hb_power_q,
        &mut frame_energy_q,
        &mut vad_st.frame_sb_energy_scale,
        i32::from(bandwidth),
    );

    subband_fft(real_buffer, imag_buffer, &mut spec_amp, 0, q_cldfb);

    frame_spec_dif_cor_rate(vad_st, &spec_amp, add(q_cldfb, 8));

    spec_center(
        ener_buffer,
        &mut vad_st.sp_center,
        i32::from(bandwidth),
        sb_power_q,
    );

    let frameloop = vad_st.frameloop;
    ltd_stable(vad_st, frame_energy, frameloop, frame_energy_q);

    spec_flatness(&spec_amp, &mut vad_st.smooth_spec_amp, &mut vad_st.sfm);

    let music_backgound_f = bg_music_decision(vad_st, frame_energy, frame_energy_q);

    snr_calc(
        vad_st,
        frame_energy2_q,
        &mut snr,
        &mut tsnr,
        frame_energy2,
        i32::from(bandwidth),
    );

    calc_snr_flux(tsnr, &mut vad_st.pre_snr, &mut snr_flux);

    let (fg_energy, fg_energy_count) = (vad_st.fg_energy, vad_st.fg_energy_count);
    let (bg_energy, bg_energy_count) = (vad_st.bg_energy, vad_st.bg_energy_count);
    let lt_noise_sp_center0 = vad_st.lt_noise_sp_center0;
    calc_lt_snr(
        vad_st,
        &mut lt_snr_org,
        &mut lt_snr,
        fg_energy,
        fg_energy_count,
        bg_energy,
        bg_energy_count,
        bandwidth,
        lt_noise_sp_center0,
    );

    calc_lf_snr(
        &mut vad_st.lf_snr_smooth,
        &mut lf_snr,
        vad_st.l_speech_snr,
        vad_st.l_speech_snr_count,
        vad_st.l_silence_snr,
        vad_st.l_silence_snr_count,
        vad_st.fg_energy_count,
        vad_st.bg_energy_count,
        bandwidth,
    );

    let vad_flag = comvad_decision(
        vad_st,
        lf_snr,
        lt_snr_org,
        lt_snr,
        snr_flux,
        snr,
        tsnr,
        frame_energy2,
        music_backgound_f,
        frame_energy2_q,
        cldfb_addition,
        vada_flag,
    );

    let frameloop = vad_st.frameloop;
    let vad_flag_for_bk_update = vad_st.vad_flag_for_bk_update;
    let update_flag = i32::from(update_decision(
        vad_st,
        frame_energy,
        hb_power,
        frameloop,
        bandwidth,
        frame_energy_q,
        hb_power_q,
        snr,
        tsnr,
        vad_flag_for_bk_update,
        music_backgound_f,
    ));

    let vad_flag_for_bk_update = vad_st.vad_flag_for_bk_update;
    update_state(
        vad_st,
        vad_flag_for_bk_update,
        frame_energy2,
        frame_energy2_q,
        update_flag,
        music_backgound_f,
        hb_power,
        hb_power_q,
        snr,
    );

    vad_flag
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resets_a_dirty_detector_to_the_reference_start_values() {
        let mut state = TCldfbVadState::zeroed();
        state.frameloop = 9;
        state.frames_power_32[55] = 9;
        state.sp_center = [9; 4];
        assert_eq!(vad_init(&mut state), 0);
        assert_eq!(state.frameloop, 0);
        assert_eq!(state.frames_power_32[55], 0);
        assert_eq!(state.sp_center, [1228; 4]);
        assert_eq!(state.t_bg_energy_sum.s16_exp, 37);
        assert_eq!(state.fg_energy_count, 16);
    }

    #[test]
    fn the_run_counters_saturate_at_2048() {
        let mut state = TCldfbVadState::zeroed();
        state.bw_index = 2;
        state.frame_energy_smooth_scale = 30;
        state.continuous_noise_num = 2048;
        update_state(&mut state, 0, 1 << 20, 30, 0, 0, 0, 20, 0);
        assert_eq!(state.continuous_noise_num, 2048);
        assert_eq!(state.continuous_speech_num2, 0);

        state.continuous_speech_num = 2048;
        state.continuous_speech_num2 = 2048;
        update_state(&mut state, 1, 1 << 20, 30, 0, 0, 0, 20, 0);
        assert_eq!(state.continuous_speech_num, 2048);
        assert_eq!(state.continuous_speech_num2, 2048);
        assert_eq!(state.continuous_noise_num, 0);
    }

    #[test]
    fn silence_after_a_long_speech_run_caps_the_speech_counter_at_nine() {
        let mut state = TCldfbVadState::zeroed();
        state.bw_index = 2;
        state.continuous_noise_num = 3;
        state.continuous_speech_num = 40;
        update_state(&mut state, 0, 1 << 20, 30, 0, 0, 0, 20, 0);
        assert_eq!(state.continuous_speech_num, 9);
        assert_eq!(state.continuous_noise_num, 4);
        // a long noise run forgets the speech run altogether
        state.continuous_noise_num = 11;
        update_state(&mut state, 0, 1 << 20, 30, 0, 0, 0, 20, 0);
        assert_eq!(state.continuous_speech_num, 0);
    }
}
