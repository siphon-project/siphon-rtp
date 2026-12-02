//! TS 26.442 `lib_enc/spec_center.c`: the spectral centre of gravity of the CLDFB subband
//! energies, over bands 0..9 (both centres) and the wider range the bandwidth gives.

// Index loops mirror the reference's `for (i = ...)` over several arrays at once.
#![allow(clippy::needless_range_loop)]

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{CLDFBVAD_SWB_ID, CLDFBVAD_WB_ID, CNT0P1, SP_CENTER_Q};
use crate::evs::com::basop_util::limit_scale32;
use crate::evs::rom::{I_T_1, I_T_2};
use crate::itu::basic_ops::{add, extract_h, l_add, l_shl, l_shr, mult, norm_l, shr, sub};
use crate::itu::stl2009::div_l;

/// The shared division `t_sp_center_num / frame_power_den`, normalised, and its Q-format
/// correction to `SP_CENTER_Q`.
fn sp_center_divide(t_sp_center_num: i32, frame_power_den: i32, q_t_sc: i16, q_f_p: i16) -> i16 {
    let q_t_sp_center = sub(norm_l(t_sp_center_num), 1);
    let q_frame_power = norm_l(frame_power_den);
    let t_sp_center_num = l_shl(t_sp_center_num, q_t_sp_center);
    let frame_power_den = l_shl(frame_power_den, q_frame_power);

    let d_t_sp_center = div_l(t_sp_center_num, extract_h(frame_power_den));

    let mut d_t_sp_center_qtmp = add(q_t_sc, q_t_sp_center);
    d_t_sp_center_qtmp = sub(d_t_sp_center_qtmp, q_frame_power);
    d_t_sp_center_qtmp = sub(d_t_sp_center_qtmp, q_f_p);
    d_t_sp_center_qtmp = add(d_t_sp_center_qtmp, 15);
    d_t_sp_center_qtmp = sub(d_t_sp_center_qtmp, SP_CENTER_Q);

    shr(d_t_sp_center, d_t_sp_center_qtmp)
}

/// `spec_center`: update `sp_center[0]` (smoothed), `sp_center[2]` and `sp_center[3]` from the
/// subband energies `sb_power` (Q`q_sb_p`) for the bandwidth `bandwith` (1 NB, 2 WB, 3 SWB, 4 FB).
pub fn spec_center(sb_power: &[i32], sp_center: &mut [i16], bandwith: i32, q_sb_p: i16) {
    let mut sb_power_shr = [0i32; 24];
    let mut t_sp_center = 0i32;
    let mut frame_power = 0i32;

    for i in 0..10 {
        sb_power_shr[i] = l_shr(sb_power[i], 5);
    }

    for i in 0..10 {
        let sb_power_mlt = mpy_32_16_1(sb_power[i], I_T_1[i]);
        t_sp_center = l_add(l_shr(sb_power_mlt, 6), t_sp_center);
        frame_power = l_add(sb_power_shr[i], frame_power); // 0-9
    }

    let t_sp_center_nb = t_sp_center;
    let frame_power_nb = frame_power;

    // +0.1
    let mut q_t_sc = sub(q_sb_p, 10);
    let mut zerop1;
    if sub(q_t_sc, 34) >= 0 {
        t_sp_center = l_shr(t_sp_center, sub(q_t_sc, 33));
        zerop1 = l_shr(CNT0P1, 1);
        q_t_sc = 33;
    } else {
        q_t_sc = sub(q_t_sc, 1);
        t_sp_center = l_shr(t_sp_center, 1);
        zerop1 = l_shr(CNT0P1, sub(34, q_t_sc));
    }
    let mut t_sp_center_num = l_add(t_sp_center, zerop1);

    let mut q_f_p = sub(q_sb_p, 5);
    if sub(q_f_p, 34) >= 0 {
        frame_power = l_shr(frame_power, sub(q_f_p, 33));
        zerop1 = l_shr(CNT0P1, 1);
        q_f_p = 33;
    } else {
        q_f_p = sub(q_f_p, 1);
        frame_power = l_shr(frame_power, 1);
        zerop1 = l_shr(CNT0P1, sub(34, q_f_p));
    }

    let mut frame_power_den = l_add(frame_power, zerop1);
    if frame_power == 0 {
        frame_power_den = CNT0P1;
        q_f_p = 34;
    }
    // div
    let d_t_sp_center = sp_center_divide(t_sp_center_num, frame_power_den, q_t_sc, q_f_p);
    sp_center[0] = add(mult(sp_center[0], 0x5999), mult(d_t_sp_center, 0x2666));
    sp_center[2] = d_t_sp_center;

    t_sp_center = 0;
    frame_power = 0;
    if bandwith == i32::from(CLDFBVAD_WB_ID) {
        for i in 10..20 {
            sb_power_shr[i] = l_shr(sb_power[i], 5);
        }

        for i in 1..20 {
            let sb_power_mlt = mpy_32_16_1(sb_power[i], I_T_2[i - 1]);
            t_sp_center = l_add(l_shr(sb_power_mlt, 8), t_sp_center);
            frame_power = l_add(sb_power_shr[i], frame_power); // 1-19
        }
        // +0.1
        q_t_sc = sub(q_sb_p, 13);

        if sub(q_t_sc, 34) >= 0 {
            t_sp_center = l_shr(t_sp_center, sub(q_t_sc, 33));
            zerop1 = l_shr(CNT0P1, 1);
            q_t_sc = 33;
        } else {
            q_t_sc = sub(q_t_sc, 1);
            t_sp_center = l_shr(t_sp_center, 1);
            zerop1 = l_shr(CNT0P1, 31.min(sub(34, q_t_sc)));
        }
        t_sp_center_num = l_add(t_sp_center, zerop1);

        q_f_p = sub(q_sb_p, 5);
        if sub(q_f_p, 34) >= 0 {
            frame_power = l_shr(frame_power, sub(q_f_p, 33));
            zerop1 = l_shr(CNT0P1, 1);
            q_f_p = 33;
        } else {
            q_f_p = sub(q_f_p, 1);
            frame_power = l_shr(frame_power, 1);
            zerop1 = l_shr(CNT0P1, sub(34, q_f_p));
        }
        frame_power_den = l_add(frame_power, zerop1);
        if frame_power == 0 {
            frame_power_den = l_add(0, CNT0P1);
            q_f_p = 34;
        }

        // div
        sp_center[3] = sp_center_divide(t_sp_center_num, frame_power_den, q_t_sc, q_f_p);
    } else if bandwith == i32::from(CLDFBVAD_SWB_ID) {
        for i in 10..24 {
            sb_power_shr[i] = l_shr(sb_power[i], 5);
        }

        for i in 1..24 {
            let sb_power_mlt = mpy_32_16_1(sb_power[i], I_T_2[i - 1]);
            t_sp_center = l_add(l_shr(sb_power_mlt, 9), t_sp_center);
            frame_power = l_add(sb_power_shr[i], frame_power); // 1-23
        }

        // +0.1
        q_t_sc = sub(q_sb_p, 14);

        if sub(q_t_sc, 34) >= 0 {
            t_sp_center = l_shr(t_sp_center, limit_scale32(sub(q_t_sc, 33)));
            zerop1 = l_shr(CNT0P1, 1);
            q_t_sc = 33;
        } else {
            q_t_sc = sub(q_t_sc, 1);
            t_sp_center = l_shr(t_sp_center, 1);
            zerop1 = l_shr(CNT0P1, limit_scale32(sub(34, q_t_sc)));
        }
        t_sp_center_num = l_add(t_sp_center, zerop1);

        q_f_p = sub(q_sb_p, 5);
        if sub(q_f_p, 34) >= 0 {
            frame_power = l_shr(frame_power, sub(q_f_p, 33));
            zerop1 = l_shr(CNT0P1, 1);
            q_f_p = 33;
        } else {
            q_f_p = sub(q_f_p, 1);
            frame_power = l_shr(frame_power, 1);
            zerop1 = l_shr(CNT0P1, sub(34, q_f_p));
        }
        frame_power_den = l_add(frame_power, zerop1);
        if frame_power == 0 {
            frame_power_den = l_add(0, CNT0P1);
            q_f_p = 34;
        }

        // div
        sp_center[3] = sp_center_divide(t_sp_center_num, frame_power_den, q_t_sc, q_f_p);
    } else {
        t_sp_center = t_sp_center_nb;
        frame_power = frame_power_nb;

        let d_t_sp_center = if frame_power == 0 {
            0
        } else {
            // div
            let q_t_sp_center = sub(norm_l(t_sp_center), 1);
            let q_frame_power = norm_l(frame_power);
            t_sp_center_num = l_shl(t_sp_center, q_t_sp_center);
            frame_power_den = l_shl(frame_power, q_frame_power);

            let quotient = div_l(t_sp_center_num, extract_h(frame_power_den));
            shr(
                quotient,
                sub(add(sub(q_t_sp_center, q_frame_power), 10), SP_CENTER_Q),
            )
        };

        sp_center[0] = add(mult(sp_center[0], 0x5999), mult(d_t_sp_center, 0x2666));
        sp_center[2] = d_t_sp_center;

        t_sp_center = 0;
        frame_power = 0;
        for i in 1..10 {
            let sb_power_mlt = mpy_32_16_1(sb_power[i], I_T_1[i - 1]);
            t_sp_center = l_add(l_shr(sb_power_mlt, 6), t_sp_center);
            frame_power = l_add(sb_power_shr[i], frame_power); // 1-9
        }
        if frame_power == 0 {
            sp_center[3] = 0;
        } else {
            // div
            let q_t_sp_center = sub(norm_l(t_sp_center), 1);
            let q_frame_power = norm_l(frame_power);
            t_sp_center_num = l_shl(t_sp_center, q_t_sp_center);
            frame_power_den = l_shl(frame_power, q_frame_power);

            let quotient = div_l(t_sp_center_num, extract_h(frame_power_den));
            sp_center[3] = shr(
                quotient,
                sub(add(sub(q_t_sp_center, q_frame_power), 10), SP_CENTER_Q),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silence_keeps_the_centre_at_zero_for_every_bandwidth() {
        // the narrowband (and full-band) path divides by the bare frame power and returns 0; the
        // wideband and super-wideband paths regularise both sides with 0.1 and give 1.0 Q10
        for (bandwidth, expected) in [(1, 0), (2, 1024), (3, 1024), (4, 0)] {
            let mut sp_center = [0i16; 4];
            spec_center(&[0; 60], &mut sp_center, bandwidth, 40);
            assert_eq!(sp_center[3], expected, "bandwidth {bandwidth}");
        }
    }
}
