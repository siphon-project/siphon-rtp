//! TS 26.442 `lib_enc/ltd_stable.c`: time-domain stability of the frame energy, as the relative
//! variance of the last 8, 14 and 20 frame-pair amplitudes, and its smoothing.

// Index loops mirror the reference's `for (i = ...)` over several arrays at once.
#![allow(clippy::needless_range_loop)]

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{CNT0P0001, CNT0P001, ITD_STABLE_RATE_Q};
use crate::evs::com::basop_util::{limit_scale16, limit_scale32};
use crate::evs::enc::state::TCldfbVadState;
use crate::evs::enc::vad_basop::fix_sqrt;
use crate::itu::basic_ops::{
    add, extract_h, l_abs, l_add, l_deposit_l, l_mult, l_shl, l_shr, l_sub, mult, norm_l, shr, sub,
};
use crate::itu::stl2009::div_l;

/// Headroom of the largest magnitude among `values` (31 if all are zero).
fn leading_zeros_of_max_magnitude(values: &[i32]) -> i16 {
    let mut max_val = 0i32;
    for value in values {
        max_val = max_val.max(l_abs(*value));
    }
    if max_val != 0 {
        norm_l(max_val)
    } else {
        31
    }
}

/// The 14-frame and 8-frame stability rates, which share their shape: `count` frame-pair
/// amplitudes, scaled by their headroom, mean `seg_amp32 = Σ(x >> shift) * seg_mul`, variance
/// `dif32` against that mean and power `apow32`, both regularised by `0.0001` before dividing.
/// `qsum_apow_offset` is the reference's `37` (14 frames) or `36` (8 frames).
fn ltd_stable_segment(
    mid_frame_ampadd32: &[i32; 20],
    count: usize,
    shift: i16,
    seg_mul: i16,
    qsum_apow_offset: i16,
    q_frames_power32: i16,
) -> i16 {
    let mut mid_frame_amp32 = [0i32; 20];
    let mut tmp32 = [0i32; 20];

    let leadingzero_midamp = leading_zeros_of_max_magnitude(&mid_frame_ampadd32[..count]);

    for i in 0..count {
        mid_frame_amp32[i] = l_shl(mid_frame_ampadd32[i], leadingzero_midamp);
    }

    let mut seg_amp32 = 0i32;
    for i in 0..count {
        seg_amp32 = l_add(seg_amp32, l_shr(mid_frame_amp32[i], shift));
    }
    seg_amp32 = mpy_32_16_1(seg_amp32, seg_mul);

    let mut dif32 = 0i32;
    let mut apow32 = 0i32;
    let seg_amp32tmp = l_shl(seg_amp32, shift);
    for i in 0..count {
        tmp32[i] = l_sub(mid_frame_amp32[i], seg_amp32tmp);
    }

    let leadingzero_tmp32 = leading_zeros_of_max_magnitude(&tmp32[..count]);

    for value in tmp32.iter_mut().take(count) {
        *value = l_shl(*value, leadingzero_tmp32);
    }

    for i in 0..count {
        let tmp = extract_h(tmp32[i]);
        let mut tmp_mul = l_mult(tmp, tmp);
        tmp_mul = l_shr(tmp_mul, shift);
        dif32 = l_add(dif32, tmp_mul);

        let tmp = extract_h(mid_frame_amp32[i]);
        let mut mid_frame_amp_mul = l_mult(tmp, tmp);
        mid_frame_amp_mul = l_shr(mid_frame_amp_mul, shift);
        apow32 = l_add(apow32, mid_frame_amp_mul);
    }

    let mut qsum_apow32 = add(q_frames_power32, q_frames_power32);
    qsum_apow32 = add(qsum_apow32, leadingzero_midamp);
    qsum_apow32 = add(qsum_apow32, leadingzero_midamp);
    qsum_apow32 = sub(qsum_apow32, qsum_apow_offset);

    let mut qsum_dif32 = add(qsum_apow32, leadingzero_tmp32);
    qsum_dif32 = add(qsum_dif32, leadingzero_tmp32);

    // +0.1
    let zerop001;
    if sub(qsum_apow32, 44) >= 0 {
        zerop001 = l_shr(CNT0P0001, 1);
        apow32 = l_shr(apow32, limit_scale32(sub(qsum_apow32, 43)));
        qsum_apow32 = 43;
    } else {
        qsum_apow32 = sub(qsum_apow32, 1);
        apow32 = l_shr(apow32, 1);
        zerop001 = l_shr(CNT0P0001, limit_scale32(sub(44, qsum_apow32)));
    }
    apow32 = l_add(apow32, zerop001);
    if apow32 == 0 {
        apow32 = l_add(0, CNT0P0001);
        qsum_apow32 = 44;
    }

    // When `dif32` is zero the reference leaves the rate at 0 and then shifts it by a Q built
    // from the previous segment's `Q_dif` / `Q_apow`; a shift of zero is zero whatever the shift.
    if dif32 == 0 {
        return 0;
    }
    let q_dif = sub(norm_l(dif32), 1);
    let q_apow = norm_l(apow32);
    dif32 = l_shl(dif32, q_dif);
    apow32 = l_shl(apow32, q_apow);

    let rate = div_l(dif32, extract_h(apow32));

    let mut ltd_stable_rate_qtmp = add(qsum_dif32, q_dif);
    ltd_stable_rate_qtmp = sub(ltd_stable_rate_qtmp, qsum_apow32);
    ltd_stable_rate_qtmp = sub(ltd_stable_rate_qtmp, q_apow);
    ltd_stable_rate_qtmp = add(ltd_stable_rate_qtmp, 15);
    ltd_stable_rate_qtmp = sub(ltd_stable_rate_qtmp, ITD_STABLE_RATE_Q);

    ltd_stable_rate_qtmp = limit_scale16(ltd_stable_rate_qtmp);

    shr(rate, ltd_stable_rate_qtmp)
}

/// `ltd_stable`: push the current frame's amplitude into `st.frames_power_32` and update the
/// four stability rates `st.ltd_stable_rate` (the reference's `ltd_stable_rate` argument is the
/// state's own array). `q_frames_power` is the Q of `frame_energy`.
pub fn ltd_stable(st: &mut TCldfbVadState, frame_energy: i32, frameloop: i16, q_frames_power: i16) {
    let mut mid_frame_ampadd32 = [0i32; 20];
    let mut mid_frame_amp32 = [0i32; 20];
    let mut tmp16 = [0i16; 20];
    let mut tmp32 = [0i32; 20];

    let mut q_frames_power_last_32 = st.q_frames_power_32;
    let mut q_frames_power32 = q_frames_power;

    let frame_energy_sqr = fix_sqrt(frame_energy, &mut q_frames_power32);
    let mut frame_energy_sqr32 = l_deposit_l(frame_energy_sqr);
    frame_energy_sqr32 = l_shl(frame_energy_sqr32, 16);
    q_frames_power32 = add(q_frames_power32, 16);

    // +0.1
    let zerop001;
    if sub(q_frames_power32, 40) >= 0 {
        zerop001 = l_shr(CNT0P001, 1);
        frame_energy_sqr32 = l_shr(frame_energy_sqr32, sub(q_frames_power32, 39));
        q_frames_power32 = 39;
    } else {
        q_frames_power32 = sub(q_frames_power32, 1);
        frame_energy_sqr32 = l_shr(frame_energy_sqr32, 1);
        zerop001 = l_shr(CNT0P001, sub(40, q_frames_power32));
    }
    st.frames_power_32[0] = l_add(frame_energy_sqr32, zerop001);

    if sub(frameloop, 3) < 0 {
        for i in 1..40 {
            st.frames_power_32[i] = st.frames_power_32[0];
        }
    } else {
        let mut max_val = 0i32;
        for i in 1..40 {
            max_val = max_val.max(st.frames_power_32[i]);
        }
        let mut leadingzero: i16 = 31;
        if max_val != 0 {
            leadingzero = norm_l(max_val);
        }
        q_frames_power_last_32 = add(q_frames_power_last_32, leadingzero);

        if sub(q_frames_power_last_32, q_frames_power32) > 0 {
            let mut scale1 = sub(q_frames_power_last_32, q_frames_power32);
            scale1 = sub(scale1, leadingzero);
            for i in 1..40 {
                st.frames_power_32[i] = l_shr(st.frames_power_32[i], scale1);
            }
        } else {
            let scale1 = sub(q_frames_power32, q_frames_power_last_32);
            st.frames_power_32[0] = l_shr(st.frames_power_32[0], scale1);
            q_frames_power32 = q_frames_power_last_32;
            for i in 1..40 {
                st.frames_power_32[i] = l_shl(st.frames_power_32[i], leadingzero);
            }
        }
    }

    for i in 0..20 {
        mid_frame_ampadd32[i] = l_add(
            l_shr(st.frames_power_32[2 * i], 1),
            l_shr(st.frames_power_32[2 * i + 1], 1),
        );
    }

    let mut max_val = 0i32;
    for value in &mid_frame_ampadd32 {
        max_val = max_val.max(*value);
    }
    let mut leadingzero_midamp: i16 = 31;
    if max_val != 0 {
        leadingzero_midamp = norm_l(max_val);
    }

    for i in 0..20 {
        mid_frame_amp32[i] = l_shl(mid_frame_ampadd32[i], leadingzero_midamp);
    }

    let mut seg_amp32 = 0i32;
    for value in &mid_frame_amp32 {
        seg_amp32 = l_add(seg_amp32, l_shr(*value, 5));
    }
    seg_amp32 = mpy_32_16_1(seg_amp32, 0x0666);

    let mut dif32 = 0i32;
    let mut apow32 = 0i32;

    let seg_amp32tmp = l_shl(seg_amp32, 5);
    for i in 0..20 {
        tmp32[i] = l_sub(mid_frame_amp32[i], seg_amp32tmp);
    }

    let leadingzero_tmp32 = leading_zeros_of_max_magnitude(&tmp32);

    for i in 0..20 {
        tmp16[i] = extract_h(l_shl(tmp32[i], leadingzero_tmp32));
    }

    for i in 0..20 {
        let mut tmp_mul = l_mult(tmp16[i], tmp16[i]);
        tmp_mul = l_shr(tmp_mul, 5);
        dif32 = l_add(dif32, tmp_mul);

        let tmp = extract_h(mid_frame_amp32[i]);
        let mut mid_frame_amp_mul = l_mult(tmp, tmp);
        mid_frame_amp_mul = l_shr(mid_frame_amp_mul, 5);
        apow32 = l_add(apow32, mid_frame_amp_mul);
    }

    let mut q_dif: i16 = 0;
    let mut q_apow: i16 = 0;
    if dif32 == 0 {
        st.ltd_stable_rate[0] = 0;
    } else {
        q_dif = sub(norm_l(dif32), 1);
        q_apow = norm_l(apow32);
        dif32 = l_shl(dif32, q_dif);
        apow32 = l_shl(apow32, q_apow);
        st.ltd_stable_rate[0] = div_l(dif32, extract_h(apow32));
    }

    let mut ltd_stable_rate_qtmp = sub(q_dif, q_apow);
    ltd_stable_rate_qtmp = add(ltd_stable_rate_qtmp, leadingzero_tmp32);
    ltd_stable_rate_qtmp = add(ltd_stable_rate_qtmp, leadingzero_tmp32);
    ltd_stable_rate_qtmp = add(ltd_stable_rate_qtmp, 15);
    ltd_stable_rate_qtmp = sub(ltd_stable_rate_qtmp, ITD_STABLE_RATE_Q);

    ltd_stable_rate_qtmp = limit_scale16(ltd_stable_rate_qtmp);
    st.ltd_stable_rate[0] = shr(st.ltd_stable_rate[0], ltd_stable_rate_qtmp);

    st.ltd_stable_rate[1] =
        ltd_stable_segment(&mid_frame_ampadd32, 14, 4, 0x0924, 37, q_frames_power32);
    st.ltd_stable_rate[2] =
        ltd_stable_segment(&mid_frame_ampadd32, 8, 3, 0x1000, 36, q_frames_power32);
    st.ltd_stable_rate[3] = add(
        mult(st.ltd_stable_rate[3], 0x7333),
        mult(st.ltd_stable_rate[2], 0x0ccc),
    );

    for i in (1..56).rev() {
        st.frames_power_32[i] = st.frames_power_32[i - 1];
    }
    st.q_frames_power_32 = q_frames_power32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_frame_history_shifts_by_one_and_remembers_the_scale() {
        let mut st = TCldfbVadState::zeroed();
        st.q_frames_power_32 = 31;
        ltd_stable(&mut st, 1 << 28, 0, 30);
        // the first frames fill the whole window with the current amplitude
        assert_eq!(st.frames_power_32[1], st.frames_power_32[39]);
        assert_ne!(st.frames_power_32[1], 0);
        assert_eq!(st.frames_power_32[55], 0);
        assert_ne!(st.q_frames_power_32, 31);
    }

    #[test]
    fn a_constant_signal_is_perfectly_stable() {
        let mut st = TCldfbVadState::zeroed();
        st.q_frames_power_32 = 31;
        for frame in 0..8 {
            ltd_stable(&mut st, 1 << 28, frame, 30);
        }
        // identical amplitudes: zero variance in every window
        assert_eq!(st.ltd_stable_rate[0], 0);
        assert_eq!(st.ltd_stable_rate[1], 0);
        assert_eq!(st.ltd_stable_rate[2], 0);
    }
}
