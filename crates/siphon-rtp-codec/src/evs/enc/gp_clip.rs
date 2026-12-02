//! TS 26.442 `lib_enc/gp_clip_fx.c`: gain of pitch clipping.
//!
//! The gain needs to be limited (gain pitch < 1.0) when one of the following cases occurs: a
//! resonance on the LPC filter (lp_disp < 60 Hz) and a good pitch prediction (lp_gp > 0.9), or the
//! target energy drops by 6 dB and a good pitch prediction (lp_gp > 1.0).

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    ACELP_6K60, ACELP_8K85, GENERIC, INACTIVE, LD_DATA_SCALE, LG10, L_SUBFR, M, TRANSITION,
};
use crate::evs::com::basop_util::basop_util_log2;
use crate::evs::com::log2::log2_norm_lc;
use crate::itu::basic_ops::{
    add, extract_h, extract_l, l_add, l_mac, l_mult, l_shl, l_shr, mult, norm_l, round_word, shl,
    sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::{l_mac0, mac_r};

/// `DIST_ISF_MAX_IO`: 150 Hz (6400 Hz = 16384).
const DIST_ISF_MAX_IO: i16 = 384;
/// `DIST_ISF_MAX`: 120 Hz (6400 Hz = 16384).
const DIST_ISF_MAX: i16 = 307;
/// `DIST_ISF_THRES`: 60 (6400 Hz = 16384).
const DIST_ISF_THRES: i16 = 154;
/// `GAIN_PIT_THRES`: 0.9 in Q14.
const GAIN_PIT_THRES: i16 = 14746;
/// `GAIN_PIT_MIN`: 0.6 in Q14.
const GAIN_PIT_MIN: i16 = 9830;
/// `ALPHA1`: 0.98.
const ALPHA1: i16 = 32113;
/// `ALPHA4`: 0.99.
const ALPHA4: i16 = 32440;
/// `WINDOW_SIZE`.
const WINDOW_SIZE: i16 = 50;
/// `THRESH_TYPE`: 0.85 in Q14.
const THRESH_TYPE: i16 = 13926;
/// `THRESH_VOICING`: 0.86 in Q14.
const THRESH_VOICING: i16 = 14090;

/// Whether `core_brate` is one of the two lowest AMR-WB IO rates, which have their own limits.
fn is_low_amr_wb_rate(core_brate: i32) -> bool {
    core_brate == i32::from(ACELP_6K60) || core_brate == i32::from(ACELP_8K85)
}

/// `init_gp_clip_fx`: initialise the memory of the gain of pitch clipping algorithm.
pub fn init_gp_clip(mem: &mut [i16]) {
    mem[0] = DIST_ISF_MAX;
    mem[1] = GAIN_PIT_MIN;
    mem[2] = 0;
    mem[3] = 0;
    mem[4] = 0;
    mem[5] = 13107; // 0.8, Q14
}

/// `gp_clip_fx`: whether the gain of pitch of the subframe at `i_subfr` has to be clipped (1) or
/// not (0). `voicing` holds the normalised correlations of the open-loop pitch (Q15), `xn` the
/// target vector (`L_SUBFR` samples, scaled by `q_new`), `mem` the six words of the clipping
/// memory (see [`init_gp_clip`]) and `q_new` the scaling factor of `xn`.
#[must_use]
pub fn gp_clip(
    core_brate: i32,
    voicing: &[i16],
    i_subfr: i16,
    coder_type: i16,
    xn: &[i16],
    mem: &mut [i16],
    q_new: i16,
) -> i16 {
    let mut clip: i16 = 0;
    if is_low_amr_wb_rate(core_brate) {
        // clipping is activated when filtered pitch gain > threshold (0.94 to 1 in Q14)
        let thres = add(
            14746,
            mult(1638, extract_l(l_mult(mem[0], 16384 / DIST_ISF_MAX_IO))),
        );
        if sub(mem[1], thres) > 0 {
            clip = 1;
        }
    } else if sub(mem[0], DIST_ISF_THRES) < 0 && sub(mem[1], GAIN_PIT_THRES) > 0 {
        clip = 1;
    }

    let mut ener = l_mac(1, xn[0], xn[0]);
    for &sample in &xn[1..L_SUBFR as usize] {
        ener = l_mac(ener, sample, sample);
    }

    // ener = 10.0f*(float)log10(ener)
    let mut e_ener = norm_l(ener);
    let f_ener = log2_norm_lc(l_shl(ener, e_ener));
    e_ener = sub(30, e_ener);
    e_ener = sub(e_ener, q_new);
    ener = mpy_32_16(e_ener, f_ener, LG10);
    let wener = round_word(l_shl(ener, 10));

    if sub(wener, sub(mem[2], 1536)) < 0 && sub(mem[1], 16384) > 0 {
        clip = 1;
    }

    mem[2] = wener;

    let mut l_tmp = l_mult(ALPHA1, mem[4]);

    if sub(coder_type, GENERIC) == 0
        || sub(coder_type, TRANSITION) == 0
        || sub(coder_type, INACTIVE) == 0
    {
        // mem[4] = (1-ALPHA1) + ALPHA1 * mem[4], if branch taken
        // mem[4] = ALPHA1 * mem[4], otherwise
        l_tmp = l_add(l_tmp, 32768 * (32768 - i32::from(ALPHA1)));
    }
    mem[4] = round_word(l_tmp);

    l_tmp = l_mult(ALPHA4, mem[5]);
    if i_subfr == 0 {
        // mem[5] = (1-ALPHA4) * voicing[0] + ALPHA4 * mem[5]
        // /2 to put voicing from Q15 to Q14
        mem[5] = mac_r(l_tmp, ((32768 - i32::from(ALPHA4)) / 2) as i16, voicing[0]);
    }

    if sub(i_subfr, 2 * L_SUBFR) == 0 {
        // mem[5] = (1-ALPHA4) * voicing[1] + ALPHA4 * mem[5]
        // /2 to put voicing from Q15 to Q14
        mem[5] = mac_r(l_tmp, ((32768 - i32::from(ALPHA4)) / 2) as i16, voicing[1]);
    }

    if sub(mem[3], WINDOW_SIZE) > 0 {
        if sub(mem[4], THRESH_TYPE) > 0 && sub(mem[5], THRESH_VOICING) > 0 {
            clip = 1;
        }
    } else {
        mem[3] = add(mem[3], 1);
    }

    clip
}

/// `1.0f - ALPHA1` in Q30.
const ALPHA1_M1: i32 = 21_474_836;
/// `1.0f - ALPHA4` in Q30.
const ALPHA4_M1: i32 = 10_737_408;

/// `Mode2_gp_clip`: whether the gain of pitch of the subframe at `i_subfr` of the LPD (MODE2)
/// encoder has to be clipped (1) or not (0), the same decision as [`gp_clip`] with the energy of
/// the target `xn` (`l_subfr` samples, Q`q_xn`) measured by `BASOP_Util_Log2`. `voicing` holds the
/// normalised correlations of the open-loop pitch (Q15) and `mem` the clipping memory (see
/// [`init_gp_clip`]; `mem[2]` is 8Q7 here).
#[must_use]
pub fn mode2_gp_clip(
    voicing: &[i16],
    i_subfr: i16,
    coder_type: i16,
    xn: &[i16],
    mem: &mut [i16],
    l_subfr: i16,
    q_xn: i16,
) -> i16 {
    let mut clip: i16 = 0;

    if sub(mem[0], DIST_ISF_THRES) < 0 && sub(mem[1], GAIN_PIT_THRES) > 0 {
        clip = 1;
    }

    // ener_exp = exp_xn * 2 + 1
    let exp_xn = add(shl(sub(15, q_xn), 1), 1);
    let mut wener = l_shr(21_474_836, exp_xn.min(31)); // 0.01f Q31
    wener = wener.max(1);

    for &sample in &xn[..usize::try_from(l_subfr).unwrap_or(0)] {
        wener = l_mac0(wener, sample, sample);
    }

    // wener = 10.0f*(float)log10(wener);
    wener = basop_util_log2(wener);
    wener = l_add(wener, l_shl(i32::from(exp_xn), 31 - LD_DATA_SCALE));
    wener = mpy_32_16_1(wener, LG10); // wener in 8Q7
                                      // GPCLIP_E is 6+2, so the reference's `#if (GPCLIP_E != 6+2)` shift is compiled out
    let tmp = round_word(wener);
    // exponent of wener = 6+2

    if sub(tmp, sub(mem[2], 768)) < 0 && sub(mem[1], 16384) > 0 {
        clip = 1;
    }

    mem[2] = tmp; // wener in 8Q7 format
    let mut l_tmp = mpy_32_16_1(i32::from(ALPHA1), mem[4]); // mem[4] in Q14 format, l_tmp in Q14

    if sub(coder_type, GENERIC) == 0 || sub(coder_type, TRANSITION) == 0 {
        l_tmp = l_add(l_tmp, ALPHA1_M1);
    }
    mem[4] = round_word(l_tmp);

    l_tmp = mpy_32_16_1(i32::from(ALPHA4), mem[5]); // mem[5] in Q14 format, l_tmp in Q14
    if i_subfr == 0 {
        // voicing: Q15
        mem[5] = round_word(l_add(mpy_32_16_1(ALPHA4_M1, voicing[0]), l_tmp));
    } else if sub(i_subfr, shl(l_subfr, 1)) == 0 {
        mem[5] = round_word(l_add(mpy_32_16_1(ALPHA4_M1, voicing[1]), l_tmp));
    }

    if sub(mem[3], WINDOW_SIZE) > 0 {
        if sub(mem[4], THRESH_TYPE) > 0 && sub(mem[5], THRESH_VOICING) > 0 {
            clip = 1;
        }
    } else {
        mem[3] = add(mem[3], 1);
    }

    clip
}

/// `gp_clip_test_isf_fx`: check the minimum distance of the ISFs for the pitch gain clipping
/// flag, and low-pass filter it into `mem[0]`. `opt_amr_wb == 1` leaves the last ISF out.
pub fn gp_clip_test_isf(core_brate: i32, isf: &[i16], mem: &mut [i16], opt_amr_wb: i16) {
    let mut dist_min = sub(isf[1], isf[0]);

    let mut m = M;
    if sub(opt_amr_wb, 1) == 0 {
        m = M - 1;
    }

    for i in 2..m as usize {
        let dist = sub(isf[i], isf[i - 1]);
        dist_min = dist.min(dist_min);
    }

    let mut dist = extract_h(l_mac(l_mult(26214, mem[0]), 6554, dist_min));

    if is_low_amr_wb_rate(core_brate) {
        dist = dist.min(DIST_ISF_MAX_IO);
    } else {
        dist = dist.min(DIST_ISF_MAX);
    }
    mem[0] = dist;
}

/// `gp_clip_test_lsf_fx`: check the minimum distance of the LSFs (frequency domain, 14Q1 x 1.28)
/// for the pitch gain clipping flag, and low-pass filter it into `mem[0]`. `m` is the number of
/// LSFs the minimum runs over; the primary-mode encoder passes 0, which leaves only the first
/// distance (`lsf[1] - lsf[0]`), exactly as the reference does.
pub fn gp_clip_test_lsf(lsf: &[i16], mem: &mut [i16], m: i16) {
    let mut dist_min = sub(lsf[1], lsf[0]);

    for i in 2..m.saturating_sub(1).max(0) as usize {
        let dist = sub(lsf[i], lsf[i - 1]);
        dist_min = dist.min(dist_min);
    }
    // dist = 0.8f * mem[0] + 0.2f * dist_min
    let dist = mac_r(l_mult(26214, mem[0]), 6554, dist_min).min(DIST_ISF_MAX);

    mem[0] = dist;
}

/// `gp_clip_test_gain_pit_fx`: low-pass filtering of the quantised pitch gain `gain_pit` (Q14) into
/// `mem[1]` for the pitch gain clipping flag.
pub fn gp_clip_test_gain_pit(core_brate: i32, gain_pit: i16, mem: &mut [i16]) {
    let mut l_tmp;
    if is_low_amr_wb_rate(core_brate) {
        l_tmp = l_mult(32113, mem[1]); // long term LTP gain average (>250ms)
        l_tmp = l_mac(l_tmp, 655, gain_pit);
    } else {
        l_tmp = l_mult(29491, mem[1]);
        l_tmp = l_mac(l_tmp, 3277, gain_pit);
    }
    let gain = extract_h(l_tmp);
    mem[1] = gain.max(GAIN_PIT_MIN);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lsf_test_with_no_loop_filters_the_first_distance_into_the_memory() {
        let lsf = [100, 400, 450, 900, 1000, 1500, 1600, 2000];
        let mut mem = [200, 0, 0, 0, 0, 0];
        gp_clip_test_lsf(&lsf, &mut mem, 0);
        // 0.8 * 200 + 0.2 * 300
        assert_eq!(mem[0], 220);
        // the filtered distance is limited to DIST_ISF_MAX
        let mut mem = [i16::MAX, 0, 0, 0, 0, 0];
        gp_clip_test_lsf(&lsf, &mut mem, 0);
        assert_eq!(mem[0], DIST_ISF_MAX);
        // with m = 5 the loop finds the 50 apart pair
        let mut mem = [0; 6];
        gp_clip_test_lsf(&lsf, &mut mem, 5);
        assert_eq!(mem[0], 10);
    }

    #[test]
    fn initialises_the_six_memory_words() {
        let mut mem = [i16::MAX; 6];
        init_gp_clip(&mut mem);
        assert_eq!(mem, [DIST_ISF_MAX, GAIN_PIT_MIN, 0, 0, 0, 13107]);
    }

    #[test]
    fn the_gain_memory_low_passes_the_pitch_gain_and_never_drops_below_the_floor() {
        let mut mem = [0, GAIN_PIT_MIN, 0, 0, 0, 0];
        gp_clip_test_gain_pit(12650, 0, &mut mem);
        assert_eq!(mem[1], GAIN_PIT_MIN);
        // a high gain raises the average
        mem[1] = 16000;
        gp_clip_test_gain_pit(12650, 16000, &mut mem);
        assert!(mem[1] > 15000);
    }

    #[test]
    fn the_isf_distance_memory_is_capped_per_rate() {
        let isf: [i16; 16] = core::array::from_fn(|i| (i as i16) * 1000);
        let mut mem = [DIST_ISF_MAX_IO, 0, 0, 0, 0, 0];
        gp_clip_test_isf(6600, &isf, &mut mem, 1);
        assert_eq!(mem[0], DIST_ISF_MAX_IO);
        let mut mem = [DIST_ISF_MAX_IO, 0, 0, 0, 0, 0];
        gp_clip_test_isf(12650, &isf, &mut mem, 1);
        assert_eq!(mem[0], DIST_ISF_MAX);
    }

    #[test]
    fn a_silent_resonant_subframe_clips_and_a_fresh_memory_does_not() {
        let mut mem = [0i16; 6];
        init_gp_clip(&mut mem);
        let voicing = [20000i16; 3];
        assert_eq!(
            gp_clip(12650, &voicing, 0, GENERIC, &[100; 64], &mut mem, 0),
            0
        );
        // a narrow ISF distance with a high pitch gain average
        let mut mem = [100, 16000, 0, 0, 0, 13107];
        assert_eq!(
            gp_clip(12650, &voicing, 64, GENERIC, &[0; 64], &mut mem, 0),
            1
        );
    }
}
