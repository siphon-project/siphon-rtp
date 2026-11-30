//! TS 26.442 `lib_enc/vad_proc.c`: the CLDFB-domain voice activity detector (initialisation).

use crate::evs::cnst::{
    BG_ENG_NUM, PRE_SNR_NUM, PRE_SPEC_DIF_NUM, SPEC_AMP_NUM, SP_CENTER_NUM, STABLE_NUM,
};
use crate::evs::enc::state::TCldfbVadState;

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
}
