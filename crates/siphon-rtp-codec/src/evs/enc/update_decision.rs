//! TS 26.442 `lib_enc/update_decision.c`: the background-music decision and the decision whether
//! the background energy model may be updated with the current frame.

// Index loops mirror the reference's `for (i = ...)` over several arrays at once.
#![allow(clippy::needless_range_loop)]

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{CLDFBVAD_NB_ID, CLDFBVAD_SWB_ID, EVS_SW_MAX, SP_CENTER_Q};
use crate::evs::enc::state::TCldfbVadState;
use crate::evs::enc::vad_basop::{vad_l_add, vad_l_cmp};
use crate::itu::basic_ops::{
    abs_s, add, extract_h, extract_l, l_add, l_deposit_l, l_mult, l_shl, l_shr, l_sub, mult,
    norm_l, sub,
};
use crate::itu::stl2009::div_l;

/// The frame energy scaled by `fg_energy_count` in the form both decisions compare against
/// `fg_energy`: `(frame_energy * normalised(fg_energy_count * 18842), its Q)`.
fn frame_energy_mcount(st: &TCldfbVadState, frame_energy: i32, frame_energy_q: i16) -> (i32, i16) {
    let mut tmp1 = l_mult(st.fg_energy_count, 18842);
    let tmp1_q = norm_l(tmp1);
    tmp1 = l_shl(tmp1, tmp1_q);
    let tmp_norm = extract_h(tmp1);
    let frame_energy_mcount = mpy_32_16_1(frame_energy, tmp_norm);

    let mut fg_energy_qtmp = sub(frame_energy_q, 18);
    fg_energy_qtmp = add(fg_energy_qtmp, tmp1_q);
    (frame_energy_mcount, fg_energy_qtmp)
}

/// `bg_music_decision`: whether the background is music (a tonal, stable, low-flatness
/// background), tracked by `st.music_background_rate`. Returns the reference's
/// `music_backgound_f`.
pub fn bg_music_decision(st: &mut TCldfbVadState, frame_energy: i32, frame_energy_q: i16) -> i16 {
    let mut music_background_frame = l_add(0, 0);
    let (mcount, fg_energy_qtmp) = frame_energy_mcount(st, frame_energy, frame_energy_q);

    let cmp_result = vad_l_cmp(mcount, fg_energy_qtmp, st.fg_energy, st.fg_energy_scale);

    if sub(st.f_tonality_rate[1], 9830) > 0 || sub(st.f_tonality_rate[0], 14089) > 0 {
        // 0.6 Q14, 0.86 Q14
        if sub(st.ltd_stable_rate[0], 2359) < 0
            && sub(st.sp_center[0], 1228) > 0
            && (sub(st.sfm[0], 24903) < 0 || sub(st.sfm[1], 28835) < 0 || sub(st.sfm[2], 31456) < 0)
        {
            music_background_frame = l_add(1, 0);
        }
    }

    if music_background_frame != 0 && cmp_result > 0 && l_sub(st.fg_energy_est_start, 1) == 0 {
        st.music_background_rate = add(mult(st.music_background_rate, 31949), 819);
    } else if music_background_frame != 0 {
        st.music_background_rate = add(mult(st.music_background_rate, 32702), 66);
    } else {
        st.music_background_rate = mult(st.music_background_rate, 32670);
    }

    let mut music_backgound_f = 0;
    if sub(st.music_background_rate, 16384) > 0 {
        music_backgound_f = 1;
    }
    music_backgound_f
}

/// `update_decision`: 1 if the background energy model may be updated with this frame, 0 if not.
/// Also advances `st.update_count`, `st.tonality_rate3`, `st.lt_noise_sp_center3`,
/// `st.update_num_with_snr` and the long-time noise spectral centre.
pub fn update_decision(
    st: &mut TCldfbVadState,
    frame_energy: i32,
    hb_power: i32,
    frameloop: i16,
    bw: i16,
    frame_energy_q: i16,
    hb_power_q: i16,
    snr: i32,
    tsnr: i32,
    vad_flag: i16,
    music_backgound_f: i16,
) -> i16 {
    let mut hb_power = hb_power;
    let mut update_flag: i16 = 1;
    let mut tonality_flag: i16 = 0;

    let mut lt_bg_highf_eng_trbl = mpy_32_16_1(st.lt_bg_highf_eng, 24576);
    if sub(14, hb_power_q) > 0 {
        lt_bg_highf_eng_trbl = l_shr(lt_bg_highf_eng_trbl, sub(14, hb_power_q));
    } else {
        hb_power = l_shr(hb_power, sub(hb_power_q, 14).min(31));
    }

    let mut flag_high_eng = 0;
    if l_sub(hb_power, lt_bg_highf_eng_trbl) > 0 {
        flag_high_eng = 1;
    }

    let sp_center3_diff = sub(st.sp_center[3], st.lt_noise_sp_center3);

    if sub(frameloop, 50) > 0 {
        if sub(st.ltd_stable_rate[0], 3932) > 0 {
            // 0.12 Q15
            update_flag = 0;
        }

        let tmpout = vad_l_cmp(
            frame_energy,
            sub(frame_energy_q, 2),
            st.frame_energy_smooth,
            st.frame_energy_smooth_scale,
        );
        if sub(bw, CLDFBVAD_NB_ID) != 0 && tmpout > 0 {
            if flag_high_eng != 0 && sub(sp_center3_diff, 409) > 0 {
                update_flag = 0;
            }
            if sub(st.sp_center[3], 2864) > 0 && sub(st.ltd_stable_rate[0], 655) > 0 {
                // 2.8 Q10, 0.02 Q15
                update_flag = 0;
            }
        }
    }

    if sub(st.f_tonality_rate[1], 8192) > 0 && sub(st.ltd_stable_rate[0], 3277) > 0 {
        // 0.5 Q14, 0.1 Q15
        update_flag = 0;
    }

    if sub(st.sfm[1], 30146) < 0 && sub(st.sfm[0], 30146) < 0 && sub(st.sfm[2], 30146) < 0 {
        // 0.92 Q15
        update_flag = 0;
    }

    if sub(st.sfm[0], 26214) < 0 || sub(st.sfm[1], 25558) < 0 || sub(st.sfm[2], 26214) < 0 {
        // 0.8, 0.78, 0.8 Q15
        update_flag = 0;
    }

    // if(frame_energy > 32*st->frame_energy_smooth)
    let mut tmpout = vad_l_cmp(
        frame_energy,
        frame_energy_q,
        st.frame_energy_smooth,
        sub(st.frame_energy_smooth_scale, 5),
    );

    if tmpout > 0 {
        update_flag = 0;
    }
    let (mcount, fg_energy_qtmp) = frame_energy_mcount(st, frame_energy, frame_energy_q);

    let cmp_result = vad_l_cmp(mcount, fg_energy_qtmp, st.fg_energy, st.fg_energy_scale);

    tmpout = vad_l_cmp(frame_energy, frame_energy_q, 3, 0);

    if cmp_result > 0 && l_sub(st.fg_energy_est_start, 1) == 0 && tmpout > 0 {
        update_flag = 0;
    }

    if sub(st.f_tonality_rate[1], 9830) > 0 || sub(st.f_tonality_rate[0], 14089) > 0 {
        // 0.6 Q14, 0.86 Q14
        update_flag = 0;
        tonality_flag = 1;
    }

    st.tonality_rate3 = mult(st.tonality_rate3, 32211);
    if tonality_flag != 0 {
        st.tonality_rate3 = add(mult(st.tonality_rate3, 32211), 557);
    }

    if sub(st.tonality_rate3, 16384) > 0 {
        update_flag = 0;
    }

    if sub(st.sp_center[0], 4092) > 0 && sub(st.ltd_stable_rate[0], 1311) > 0 {
        // 4.0 Q10, 0.04 Q15
        update_flag = 0;
    }

    if sub(st.f_tonality_rate[1], 7536) > 0
        && (sub(st.sfm[1], 30473) > 0 || sub(st.ltd_stable_rate[0], 2949) > 0)
    {
        // 0.46 Q14, 0.93 Q15, 0.09 Q15
        update_flag = 0;
    }

    if (sub(st.sfm[1], 30473) < 0 && sub(st.sfm[0], 30146) < 0 && sub(st.sfm[2], 31784) < 0)
        && sub(st.f_tonality_rate[1], 8192) > 0
    {
        update_flag = 0;
    }

    if st.f_tonality_rate[1] > 7045 && st.sfm[0] < 31129 && st.sp_center[1] > 1985 {
        // 0.43 Q14, 0.95 Q15, 1.94 Q10
        update_flag = 0;
    }

    if sub(update_flag, 1) == 0 && sub(st.update_count, 1000) < 0 {
        st.update_count = add(st.update_count, 1);
    }

    if update_flag != 0 {
        st.lt_noise_sp_center3 = add(
            mult(st.lt_noise_sp_center3, 29491),
            mult(st.sp_center[3], 3277),
        );
    }

    tmpout = vad_l_cmp(
        frame_energy,
        frame_energy_q,
        st.frame_energy_smooth,
        sub(st.frame_energy_smooth_scale, 2),
    );

    if tmpout > 0
        && sub(frameloop, 100) < 0
        && sub(st.f_tonality_rate[1], 9174) < 0
        && (sub(st.sp_center[0], 1391) < 0 || sub(st.ltd_stable_rate[0], 983) < 0)
    {
        update_flag = 1;
    }

    if l_sub(snr, 10_066_329) < 0
        && tmpout < 0
        && l_sub(l_shr(tsnr, 1), 20_132_659) < 0
        && vad_flag == 0
        && sub(st.f_tonality_rate[1], 8192) < 0
        && music_backgound_f == 0
        && sub(st.ltd_stable_rate[3], 3277) < 0
    {
        update_flag = 1;
    }

    if vad_flag != 0 && l_sub(snr, 33_554_431) > 0 && sub(bw, CLDFBVAD_SWB_ID) == 0 && tmpout > 0 {
        update_flag = 0;
    }

    if vad_flag != 0 && l_sub(snr, 50_331_647) > 0 && sub(bw, CLDFBVAD_SWB_ID) != 0 && tmpout > 0 {
        update_flag = 0;
    }

    if update_flag == 0 {
        st.update_num_with_snr = 0;
    } else if vad_flag != 0 && l_sub(snr, 100_663_293) > 0 && sub(st.update_num_with_snr, 10) < 0 {
        update_flag = add(0, 0);
        st.update_num_with_snr = add(st.update_num_with_snr, 1);
    }

    if vad_flag == 0 || sub(update_flag, 1) == 0 {
        let mut tmp_fix = sub(st.sp_center[2], st.lt_noise_sp_center0);
        tmp_fix = abs_s(tmp_fix);
        if sub(tmp_fix, 2558) > 0 {
            tmp_fix = 2558; // 2.5 Q10
        }
        st.lt_noise_sp_center_diff_sum = l_add(st.lt_noise_sp_center_diff_sum, i32::from(tmp_fix));

        st.lt_noise_sp_center_diff_counter = l_add(st.lt_noise_sp_center_diff_counter, 1);
        if l_sub(st.lt_noise_sp_center_diff_counter, 128) == 0 {
            st.lt_noise_sp_center_diff_sum = mpy_32_16_1(st.lt_noise_sp_center_diff_sum, 24576);
            st.lt_noise_sp_center_diff_counter = 96;
        }

        if sub(abs_s(sub(st.sp_center[0], st.lt_noise_sp_center0)), 2455) > 0 {
            // 2.4 Q10
            st.lt_noise_sp_center0 = add(
                mult(st.lt_noise_sp_center0, 32637),
                mult(st.sp_center[0], 131),
            );
        } else if sub(abs_s(sub(st.sp_center[0], st.lt_noise_sp_center0)), 1023) > 0 {
            // 1.0 Q10
            st.lt_noise_sp_center0 = add(
                mult(st.lt_noise_sp_center0, 32440),
                mult(st.sp_center[0], 328),
            );
        } else {
            st.lt_noise_sp_center0 = add(
                mult(st.lt_noise_sp_center0, 31457),
                mult(st.sp_center[0], 1311),
            );
        }
    }

    let q_sum = sub(norm_l(st.lt_noise_sp_center_diff_sum), 1);
    let q_counter = norm_l(st.lt_noise_sp_center_diff_counter);
    let sum_num = l_shl(st.lt_noise_sp_center_diff_sum, q_sum);
    let counter_den = l_shl(st.lt_noise_sp_center_diff_counter, q_counter);

    let mut div_r;
    if extract_h(counter_den) == 0 {
        div_r = EVS_SW_MAX;
    } else {
        div_r = div_l(sum_num, extract_h(counter_den));
    }

    div_r = mult(div_r, 24576);
    let mut div_r_q = 0i16;
    let div_r_32 = vad_l_add(
        l_deposit_l(div_r),
        add(sub(q_sum, q_counter), 22),
        9830,
        15,
        &mut div_r_q,
    );
    div_r = extract_l(l_shr(div_r_32, sub(div_r_q, SP_CENTER_Q)));

    if sub(abs_s(sub(st.sp_center[2], st.lt_noise_sp_center0)), div_r) > 0
        && sub(frameloop, 200) > 0
    {
        update_flag = 0;
    }

    update_flag
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tonal_stable_low_flatness_background_is_music() {
        let mut st = TCldfbVadState::zeroed();
        st.f_tonality_rate = [0, 10_000, 0];
        st.ltd_stable_rate = [100, 0, 0, 0];
        st.sp_center = [2000, 0, 0, 0];
        st.sfm = [20_000, 30_000, 32_000];
        st.fg_energy_count = 16;
        st.fg_energy = 1 << 30;
        st.fg_energy_scale = 40;
        st.music_background_rate = 16_000;
        // a music frame that is not louder than the foreground nudges the rate up
        let flag = bg_music_decision(&mut st, 1, 0);
        assert_eq!(st.music_background_rate, add(mult(16_000, 32702), 66));
        assert_eq!(flag, 0);
        st.music_background_rate = 30_000;
        assert_eq!(bg_music_decision(&mut st, 1, 0), 1);
    }

    #[test]
    fn without_tonality_the_music_rate_decays() {
        let mut st = TCldfbVadState::zeroed();
        st.music_background_rate = 20_000;
        st.fg_energy_count = 16;
        st.fg_energy = 1 << 30;
        st.fg_energy_scale = 40;
        let flag = bg_music_decision(&mut st, 1 << 20, 30);
        assert_eq!(st.music_background_rate, mult(20_000, 32670));
        assert_eq!(flag, 1);
    }

    #[test]
    fn the_flatness_gates_block_the_background_update() {
        // Flat enough everywhere is 0.92 or more; the default test state has sfm = 0, which is
        // below both gates, so the update is refused once the warm-up override (frameloop < 100) is past
        let mut st = TCldfbVadState::zeroed();
        st.fg_energy_count = 16;
        st.fg_energy = 1 << 30;
        st.fg_energy_scale = 40;
        let flag = update_decision(&mut st, 1 << 20, 0, 150, 2, 30, 20, 0, 0, 0, 0);
        assert_eq!(flag, 0);
        assert_eq!(st.update_num_with_snr, 0);
    }
}
