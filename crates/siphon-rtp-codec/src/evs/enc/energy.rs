//! TS 26.442 `lib_enc/energy.c`: the energies of the CLDFB-domain VAD: the frame and subband
//! energies of a frame (`est_energy`) and the update of the background energy model
//! (`background_update`).

// Index loops mirror the reference's `for (i = ...)` over several arrays at once.
#![allow(clippy::needless_range_loop)]

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::CLDFBVAD_NB_ID;
use crate::evs::enc::state::{TCldfbVadState, TVadExp};
use crate::evs::enc::subband_fft::ffr_get_sf_word32;
use crate::evs::enc::vad_basop::{vad_add_exp, vad_l_add, vad_l_cmp, vad_l_div};
use crate::evs::rom::{
    BAND_NUM_TAB, BAND_SCALE_AJ, NREGION_PREOFF, REGION_INDEX, SNR_SUB_BAND_NUM,
};
use crate::itu::basic_ops::{add, l_add, l_shl, l_shr, l_sub, norm_l, sub};
use crate::itu::stl2009::l_mult0;

/// `est_energy`: frame energies from the per-band CLDFB energies `ener_buffer` (exponent
/// `ener_buffer_exp`). `frame_energy2` is the energy over bands 1.. without the last one,
/// `frame_energy` adds a bandwidth weighted band 0, `hb_power` is the energy above band 6;
/// `frame_sb_energy[..]` the non-uniform subband energies. The `*_q` outputs are the Q of the
/// respective energy; `frame_sb_energy_scale` that of `frame_sb_energy`.
pub fn est_energy(
    ener_buffer: &[i32],
    ener_buffer_exp: i16,
    frame_sb_energy: &mut [i32],
    frame_energy2_p: &mut i32,
    hb_power_p: &mut i32,
    frame_energy_p: &mut i32,
    sb_power_q: &mut i16,
    frame_energy2_q: &mut i16,
    hb_power_q: &mut i16,
    frame_energy_q: &mut i16,
    frame_sb_energy_scale: &mut i16,
    bandwidth: i32,
) {
    let sb_power = ener_buffer;
    let mut ltmp32 = 0i32;

    let band_index = (bandwidth - i32::from(CLDFBVAD_NB_ID)) as usize;
    let snr_sb_num = usize::try_from(SNR_SUB_BAND_NUM[band_index]).unwrap_or(0);
    let nregion_index = REGION_INDEX[band_index];

    let shr_tmp = BAND_SCALE_AJ[bandwidth as usize];
    let band_num = usize::try_from(BAND_NUM_TAB[bandwidth as usize]).unwrap_or(0);

    let mut frame_energy2 = l_shr(sb_power[1], shr_tmp);
    let mut hb_power = l_shr(sb_power[6], shr_tmp);
    for i in 2..band_num {
        ltmp32 = l_shr(sb_power[i], shr_tmp);
        frame_energy2 = l_add(frame_energy2, ltmp32);
        if i > 6 {
            hb_power = l_add(hb_power, ltmp32);
        }
    }
    frame_energy2 = l_sub(frame_energy2, ltmp32);

    let sb_power_tmp = l_shr(sb_power[0], shr_tmp);

    let frame_energy = if bandwidth == 1 {
        l_add(frame_energy2, mpy_32_16_1(sb_power_tmp, 0x147a))
    } else if bandwidth == 2 {
        l_add(frame_energy2, mpy_32_16_1(sb_power_tmp, 0x1eb8))
    } else {
        // bandwidth 3, 4 and the reference's unreachable `else` all use 0x23d7
        l_add(frame_energy2, mpy_32_16_1(sb_power_tmp, 0x23d7))
    };

    *frame_energy2_p = frame_energy2;
    *hb_power_p = hb_power;
    *frame_energy_p = frame_energy;
    // enerBuffer(float) = enerBuffer(fixed) * 2^(-(31-enerBuffer_exp))
    // +30 is to keep original precision
    *sb_power_q = sub(31 + 30, ener_buffer_exp);
    *frame_energy2_q = sub(*sb_power_q, shr_tmp);
    *hb_power_q = sub(*sb_power_q, shr_tmp);
    *frame_energy_q = sub(*sb_power_q, shr_tmp);

    frame_sb_energy[..6].copy_from_slice(&sb_power[..6]);

    for i in 6..snr_sb_num {
        let mut s32_copy_power = l_add(0, 0);
        let first = nregion_index[i] as usize;
        let widthsb = sub(nregion_index[i + 1], nregion_index[i]);
        let s16_max_coef_norm = sub(
            ffr_get_sf_word32(&sb_power[first..], widthsb),
            NREGION_PREOFF[i],
        );

        for j in first..nregion_index[i + 1] as usize {
            let tmpspec_amp = l_shl(sb_power[j], s16_max_coef_norm);
            s32_copy_power = l_add(s32_copy_power, tmpspec_amp);
        }
        frame_sb_energy[i] = l_shr(s32_copy_power, s16_max_coef_norm);
    }

    *frame_sb_energy_scale = *sb_power_q;
}

/// `NormEnergyWord32`: bring the first `len` entries of `vector` to the smallest of their scales
/// `pi_scale`, which is returned as `normscale`.
fn norm_energy_word32(vector: &mut [i32], len: usize, pi_scale: &[i16], normscale: &mut i16) {
    let mut min_val = pi_scale[0];

    for scale in pi_scale.iter().take(len).skip(1) {
        min_val = min_val.min(*scale);
    }

    for i in 0..len {
        vector[i] = l_shr(vector[i], sub(pi_scale[i], min_val));
    }
    *normscale = min_val;
}

/// `update_sb_bg_energy`: first-order update `sb_bg_energy = a * sb_bg_energy + b * frame_sb_energy`
/// of the subband background energies, each with its own scale.
fn update_sb_bg_energy(
    sb_bg_energy: &mut [i32],
    tbg_energy_count: &mut i16,
    p_scale_sb_energy: &mut [i16],
    snr_sb_num: usize,
    frame_sb_energy: &[i32],
    frame_sb_energy_scale: i16,
    fac_16q15_a: i16,
    tmp_q_add: i16,
    fac_16q19_b: i16,
) {
    *tbg_energy_count = add(*tbg_energy_count, 1);
    let tmp_q = add(tmp_q_add, frame_sb_energy_scale);

    for i in 0..snr_sb_num {
        let sb_bg_energy_ti = mpy_32_16_1(sb_bg_energy[i], fac_16q15_a);
        let tmp = mpy_32_16_1(frame_sb_energy[i], fac_16q19_b);
        let scale = p_scale_sb_energy[i];
        sb_bg_energy[i] = vad_l_add(
            sb_bg_energy_ti,
            scale,
            tmp,
            tmp_q,
            &mut p_scale_sb_energy[i],
        );
    }
}

/// Add the current frame energy to the running sum of the time background energy; during the
/// first 50 frames only a tenth of it.
fn add_frame_to_t_bg_energy_sum(
    t_bg_energy_sum: &TVadExp,
    exp_frame_energy: &TVadExp,
    frameloop: i16,
) -> TVadExp {
    if sub(frameloop, 50) < 0 {
        let mut q_divout = 0i16;
        let mantissa = vad_l_div(
            exp_frame_energy.s32_mantissa,
            10,
            exp_frame_energy.s16_exp,
            0,
            &mut q_divout,
        );
        let exp_frame_energy_amendment = TVadExp {
            s32_mantissa: mantissa,
            s16_exp: q_divout,
        };
        vad_add_exp(t_bg_energy_sum, &exp_frame_energy_amendment)
    } else {
        vad_add_exp(t_bg_energy_sum, exp_frame_energy)
    }
}

/// The update of the subband background energies by the slow 0.999/0.001 recursion
/// (`tmpQ = 9 + frame_sb_energy_scale`).
fn slow_background_update(
    st: &mut TCldfbVadState,
    snr_sb_num: usize,
    p_scale_sb_energy: &mut [i16; 12],
) {
    let tmp_q = add(9, st.frame_sb_energy_scale);
    for i in 0..snr_sb_num {
        let sb_bg_energy_ti = mpy_32_16_1(st.sb_bg_energy[i], 32734); // 0.999 Q15
        let tmp = mpy_32_16_1(st.frame_sb_energy[i], 16777); // 0.001 Q24
        let scale = p_scale_sb_energy[i];
        st.sb_bg_energy[i] = vad_l_add(
            sb_bg_energy_ti,
            scale,
            tmp,
            tmp_q,
            &mut p_scale_sb_energy[i],
        );
    }
}

/// `background_update`: update the time (`t_bg_energy`) and subband (`sb_bg_energy`) background
/// energies after the decision. `scale` is the Q of `frame_energy`, `update_flag` the output of
/// `update_decision`, `snr` the frequency-domain SNR.
pub fn background_update(
    st: &mut TCldfbVadState,
    scale: i16,
    frame_energy: i32,
    update_flag: i32,
    music_backgound_f: i16,
    snr: i32,
) {
    let const32fix = TVadExp {
        s16_exp: 44,
        s32_mantissa: 1_759_218_560,
    };
    let snr_sb_num =
        usize::try_from(SNR_SUB_BAND_NUM[(st.bw_index - CLDFBVAD_NB_ID) as usize]).unwrap_or(0);
    let mut scale_sb_energy = st.sb_bg_energy_scale;
    let t_bg_energy = l_add(st.t_bg_energy, 0);
    let mut t_bg_energy_sum = st.t_bg_energy_sum.clone();
    let mut p_scale_sb_energy = [0i16; 12];

    let normscal = norm_l(frame_energy);
    let exp_frame_energy = TVadExp {
        s16_exp: add(scale, normscal),
        s32_mantissa: l_shl(frame_energy, normscal),
    };
    // The reference also compares this with 46 into `cmp_lt_frame`; that value is overwritten
    // before it is read on every path, so the comparison is not repeated.
    let exp_frame_energy = vad_add_exp(&exp_frame_energy, &const32fix);

    for scale_slot in p_scale_sb_energy.iter_mut().take(snr_sb_num) {
        *scale_slot = scale_sb_energy;
    }

    if sub(st.frameloop, 60) < 0
        && sub(st.frameloop, 5) > 0
        && sub(st.f_tonality_rate[0], 9174) < 0
        && sub(st.f_tonality_rate[1], 8192) < 0
        && sub(st.ltd_stable_rate[1], 1966) < 0
        && l_sub(snr, 83_886_080) < 0
    {
        // 0.56 Q14, 0.5 Q14, 0.06 Q15
        t_bg_energy_sum =
            add_frame_to_t_bg_energy_sum(&t_bg_energy_sum, &exp_frame_energy, st.frameloop);
        update_sb_bg_energy(
            &mut st.sb_bg_energy,
            &mut st.tbg_energy_count,
            &mut p_scale_sb_energy,
            snr_sb_num,
            &st.frame_sb_energy,
            st.frame_sb_energy_scale,
            29490, // 0.90 Q15
            3,
            5242, // 0.01 Q19
        );
    }

    if l_sub(update_flag, 1) == 0 && sub(st.frameloop, 2) > 0 && music_backgound_f == 0 {
        if sub(st.bg_update_count, 16) < 0 {
            t_bg_energy_sum =
                add_frame_to_t_bg_energy_sum(&t_bg_energy_sum, &exp_frame_energy, st.frameloop);
            update_sb_bg_energy(
                &mut st.sb_bg_energy,
                &mut st.tbg_energy_count,
                &mut p_scale_sb_energy,
                snr_sb_num,
                &st.frame_sb_energy,
                st.frame_sb_energy_scale,
                31456, // 0.96 Q15
                4,
                20971, // 0.04 Q19
            );

            st.bg_update_count = add(st.bg_update_count, 1);
        } else {
            let cmp_lt_frame = vad_l_cmp(
                t_bg_energy,
                st.scale_t_bg_energy,
                exp_frame_energy.s32_mantissa,
                exp_frame_energy.s16_exp,
            );
            let cmp_pre_frame = vad_l_cmp(
                mpy_32_16_1(st.frame_energy_smooth, 24576),
                sub(st.frame_energy_smooth_scale, 5),
                exp_frame_energy.s32_mantissa,
                exp_frame_energy.s16_exp,
            );
            let cmp_tmp = vad_l_cmp(
                mpy_32_16_1(t_bg_energy, 24576),
                sub(st.scale_t_bg_energy, 4),
                exp_frame_energy.s32_mantissa,
                exp_frame_energy.s16_exp,
            );

            if cmp_lt_frame < 0 && cmp_pre_frame < 0 {
                slow_background_update(st, snr_sb_num, &mut p_scale_sb_energy);
            } else if cmp_tmp < 0 {
                t_bg_energy_sum =
                    add_frame_to_t_bg_energy_sum(&t_bg_energy_sum, &exp_frame_energy, st.frameloop);
                update_sb_bg_energy(
                    &mut st.sb_bg_energy,
                    &mut st.tbg_energy_count,
                    &mut p_scale_sb_energy,
                    snr_sb_num,
                    &st.frame_sb_energy,
                    st.frame_sb_energy_scale,
                    31456, // 0.96 Q15
                    4,
                    20971, // 0.04 Q19
                );
            } else {
                let cmp_pre_frame = vad_l_cmp(
                    t_bg_energy,
                    st.scale_t_bg_energy,
                    exp_frame_energy.s32_mantissa,
                    exp_frame_energy.s16_exp,
                );
                // Both arms add the frame; they differ only in the update constants.
                t_bg_energy_sum =
                    add_frame_to_t_bg_energy_sum(&t_bg_energy_sum, &exp_frame_energy, st.frameloop);
                let (fac_a, fac_b) = if cmp_pre_frame > 0 {
                    (31129, 26214) // 0.95 Q15, 0.05 Q19
                } else {
                    (31456, 20971) // 0.96 Q15, 0.04 Q19
                };
                update_sb_bg_energy(
                    &mut st.sb_bg_energy,
                    &mut st.tbg_energy_count,
                    &mut p_scale_sb_energy,
                    snr_sb_num,
                    &st.frame_sb_energy,
                    st.frame_sb_energy_scale,
                    fac_a,
                    4,
                    fac_b,
                );
            }
        }
    } else {
        let cmp_pre_frame = vad_l_cmp(
            t_bg_energy,
            st.scale_t_bg_energy,
            mpy_32_16_1(exp_frame_energy.s32_mantissa, 32000),
            sub(exp_frame_energy.s16_exp, 9),
        );
        let cmp_lt_frame = vad_l_cmp(
            st.sb_bg_energy[0],
            scale_sb_energy,
            mpy_32_16_1(st.frame_sb_energy[0], 20480),
            sub(st.frame_sb_energy_scale, 4),
        );

        if cmp_pre_frame > 0 && cmp_lt_frame > 0 {
            let tmp_q = add(3, st.frame_sb_energy_scale);
            for i in 0..snr_sb_num {
                let sb_bg_energy_ti = mpy_32_16_1(st.sb_bg_energy[i], 29490); // 0.90 Q15
                let tmp = mpy_32_16_1(st.frame_sb_energy[i], 26214); // 0.10 Q18
                let scale_slot = p_scale_sb_energy[i];
                st.sb_bg_energy[i] = vad_l_add(
                    sb_bg_energy_ti,
                    scale_slot,
                    tmp,
                    tmp_q,
                    &mut p_scale_sb_energy[i],
                );
            }
        } else {
            let cmp_pre_frame = vad_l_cmp(
                t_bg_energy,
                st.scale_t_bg_energy,
                mpy_32_16_1(exp_frame_energy.s32_mantissa, 20480),
                sub(exp_frame_energy.s16_exp, 4),
            );
            if cmp_pre_frame > 0 {
                slow_background_update(st, snr_sb_num, &mut p_scale_sb_energy);
            }
        }
    }

    let tmp = l_mult0(160, st.tbg_energy_count);
    let cmp_pre_frame = vad_l_cmp(
        t_bg_energy_sum.s32_mantissa,
        t_bg_energy_sum.s16_exp,
        tmp,
        0,
    );
    if cmp_pre_frame > 0 {
        let shift = norm_l(tmp);
        t_bg_energy_sum.s32_mantissa = l_shl(tmp, shift);
        t_bg_energy_sum.s16_exp = shift;
    }
    norm_energy_word32(
        &mut st.sb_bg_energy,
        snr_sb_num,
        &p_scale_sb_energy,
        &mut scale_sb_energy,
    );
    let cmp_pre_frame = vad_l_cmp(t_bg_energy, st.scale_t_bg_energy, 1, 0);

    if sub(music_backgound_f, 1) == 0
        && l_sub(st.lt_snr_org, 107_374_179) < 0
        && cmp_pre_frame > 0
        && update_flag == 0
    {
        // 3.2 Q25
        let tmp = l_shr(2147, sub(31, scale_sb_energy)); // 0.000001 Q31
        for i in 0..snr_sb_num {
            st.sb_bg_energy[i] = l_add(mpy_32_16_1(st.sb_bg_energy[i], 32112), tmp);
            // 0.98 Q15
        }
    }

    if sub(music_backgound_f, 1) == 0 {
        let cmp_pre_frame = vad_l_cmp(
            exp_frame_energy.s32_mantissa,
            exp_frame_energy.s16_exp,
            mpy_32_16_1(t_bg_energy, 5000),
            sub(st.scale_t_bg_energy, 15),
        );
        if cmp_pre_frame < 0 {
            let tmp = l_shr(2147, sub(31, scale_sb_energy)); // 0.000001 Q31
            for i in 0..snr_sb_num {
                st.sb_bg_energy[i] = l_add(mpy_32_16_1(st.sb_bg_energy[i], 32112), tmp);
            }
        }
    }

    if i32::from(st.tbg_energy_count) == 64 {
        st.tbg_energy_count = 48;
        t_bg_energy_sum.s32_mantissa = mpy_32_16_1(t_bg_energy_sum.s32_mantissa, 24575);
        // 0.75 Q15
    }

    let mut q_divout = 0i16;
    let t_bg_energy = vad_l_div(
        t_bg_energy_sum.s32_mantissa,
        i32::from(st.tbg_energy_count),
        t_bg_energy_sum.s16_exp,
        0,
        &mut q_divout,
    );
    st.scale_t_bg_energy = q_divout;
    st.t_bg_energy = t_bg_energy;
    st.sb_bg_energy_scale = scale_sb_energy;
    st.t_bg_energy_sum = t_bg_energy_sum;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn norm_energy_brings_all_entries_to_the_smallest_scale() {
        let mut vector = [1024i32, 1024, 1024];
        let mut normscale = 0;
        norm_energy_word32(&mut vector, 3, &[10, 12, 11], &mut normscale);
        assert_eq!(normscale, 10);
        assert_eq!(vector, [1024, 256, 512]);
    }

    #[test]
    fn est_energy_of_a_flat_wideband_spectrum_is_scaled_by_the_band_adjustment() {
        let ener_buffer = [1 << 20; 60];
        let mut frame_sb_energy = [0i32; 12];
        let (mut e2, mut hb, mut e1) = (0, 0, 0);
        let (mut sb_q, mut e2_q, mut hb_q, mut e1_q, mut scale) = (0, 0, 0, 0, 0);
        est_energy(
            &ener_buffer,
            20,
            &mut frame_sb_energy,
            &mut e2,
            &mut hb,
            &mut e1,
            &mut sb_q,
            &mut e2_q,
            &mut hb_q,
            &mut e1_q,
            &mut scale,
            2,
        );
        // WB: 20 bands, shift 5; bands 1..18 sum (the last one is taken off again)
        assert_eq!(e2, 18 * ((1 << 20) >> 5));
        assert_eq!(hb, 14 * ((1 << 20) >> 5)); // bands 6..19
        assert_eq!(sb_q, 61 - 20);
        assert_eq!(e2_q, 61 - 20 - 5);
        assert_eq!(scale, sb_q);
        assert_eq!(&frame_sb_energy[..6], &[1 << 20; 6]);
        assert!(e1 > e2);
    }
}
