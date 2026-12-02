//! TS 26.442 `lib_enc/frame_spec_dif_cor_rate.c`: correlation of the low-frequency spectral
//! difference with the previous frame's, smoothed into the three tonality rates.

// Index loops mirror the reference's `for (i = ...)` over several arrays at once.
#![allow(clippy::needless_range_loop)]

use crate::evs::cnst::PRE_SPEC_DIF_NUM;
use crate::evs::com::basop_util::{divide3232, limit_scale32};
use crate::evs::enc::state::TCldfbVadState;
use crate::evs::enc::vad_basop::vad_sqrt_l;
use crate::itu::basic_ops::{add, l_add, l_shl, l_shr, l_sub, norm_l, round_word, shl, sub};
use crate::itu::stl2009::{l_mac0, l_mult0};

/// `frame_spec_dif_cor_rate`: updates `st.pre_spec_low_dif`, `st.scale_spec_low_dif` and the
/// tonality rates `st.f_tonality_rate`. `scale` is the Q of `spec_amp`. (The reference passes
/// `st->f_tonality_rate` as a separate argument; its only caller passes the state's own.)
pub fn frame_spec_dif_cor_rate(st: &mut TCldfbVadState, spec_amp: &[i32], scale: i16) {
    let fix_cost1: i32 = 2_147_484; // 0.001f Q31

    let mut tmpspec_low_dif = [0i32; PRE_SPEC_DIF_NUM as usize];
    let mut max_val = 0i32;
    for i in 0..PRE_SPEC_DIF_NUM as usize {
        let mut tmp = l_sub(spec_amp[i + 6], spec_amp[i + 5]);
        if tmp < 0 {
            tmp = 0;
        }
        tmpspec_low_dif[i] = tmp;
        max_val = max_val.max(tmp);
    }
    let mut resu: i16 = 31;
    if max_val != 0 {
        resu = norm_l(max_val);
    }

    let mut m = 0i32;
    let mut dx = 0i32;
    let mut dy = 0i32;

    let scalefactor = sub(resu, 3);

    for i in 0..PRE_SPEC_DIF_NUM as usize {
        let spec_low_dif_tmp = round_word(l_shl(tmpspec_low_dif[i], scalefactor));
        m = l_mac0(m, spec_low_dif_tmp, st.pre_spec_low_dif[i]);
        dx = l_mac0(dx, spec_low_dif_tmp, spec_low_dif_tmp);
        dy = l_mac0(dy, st.pre_spec_low_dif[i], st.pre_spec_low_dif[i]);
        st.pre_spec_low_dif[i] = spec_low_dif_tmp;
    }
    dx = l_mult0(round_word(dx), round_word(dy));
    let mut tmpq = add(scale, scalefactor);
    tmpq = sub(tmpq, 16);
    let tmpq2 = add(tmpq, st.scale_spec_low_dif);
    let mut dx_q = shl(tmpq2, 1);
    dx_q = sub(dx_q, 32);
    if sub(dx_q, 31) < 0 {
        dx = l_add(dx, l_shr(fix_cost1, limit_scale32(sub(31, dx_q))));
    } else {
        dx = l_add(l_shr(dx, limit_scale32(sub(dx_q, 31))), fix_cost1);
        dx_q = 31;
    }

    dx = vad_sqrt_l(dx, &mut dx_q);

    m = l_shr(m, limit_scale32(add(sub(tmpq2, dx_q), 1)));
    let mut spec_dif_cor_rate: i16 = 16384;

    if dx != 0 {
        spec_dif_cor_rate = divide3232(m, dx);
    }

    st.f_tonality_rate[0] = spec_dif_cor_rate;
    let tmp = l_mac0(
        l_mult0(st.f_tonality_rate[1], 31456), // 0.96 Q15
        spec_dif_cor_rate,
        1311, // 0.04 Q15
    );
    st.f_tonality_rate[1] = shl(round_word(tmp), 1);
    let tmp = l_mac0(
        l_mult0(st.f_tonality_rate[2], 29490), // 0.90 Q15
        spec_dif_cor_rate,
        3277, // 0.1 Q15
    );
    st.f_tonality_rate[2] = shl(round_word(tmp), 1);
    st.scale_spec_low_dif = tmpq;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flat_spectrum_has_the_default_correlation_and_moves_the_tonality_rates() {
        let mut st = TCldfbVadState::zeroed();
        st.f_tonality_rate = [0, 8000, 8000];
        st.pre_spec_low_dif = [4095; 56];
        let spec_amp = [0i32; 120];
        frame_spec_dif_cor_rate(&mut st, &spec_amp, 20);
        // zero difference everywhere: dx is only the 0.001 floor, so the ratio of a zero
        // correlation to it is 0; the previous rates decay
        assert_eq!(st.f_tonality_rate[0], 0);
        assert_eq!(st.pre_spec_low_dif, [0; 56]);
        assert_ne!(st.f_tonality_rate[1], 8000);
    }

    #[test]
    fn the_scale_of_the_difference_is_remembered_for_the_next_frame() {
        let mut st = TCldfbVadState::zeroed();
        let mut spec_amp = [0i32; 120];
        spec_amp[10] = 1 << 20;
        frame_spec_dif_cor_rate(&mut st, &spec_amp, 18);
        // resu = norm_l(2^20) = 10, scalefactor 7, tmpq = 18 + 7 - 16
        assert_eq!(st.scale_spec_low_dif, 9);
    }
}
