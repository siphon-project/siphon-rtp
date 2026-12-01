//! TS 26.442 `lib_enc/lp_exc_e_fx.c`: low-pass filtering of the adaptive excitation, innovation
//! target construction and gain quantisation limitation.

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    ACELP_11K60, AUDIO, FULL_BAND, GENERIC, LOW_PASS, L_FRAME16K, L_SUBFR, MODE1, MODE2,
    NORMAL_OPERATION, TRANSITION,
};
use crate::evs::com::basop_util::{basop_util_divide1616_scale, sqrt16};
use crate::evs::com::flagged::l_shl_flagged;
use crate::evs::com::flagged::{
    dot_product12_flagged, dot_product12_offs_flagged, round_flagged, shl_flagged,
};
use crate::evs::com::math_op::dot_product12;
use crate::evs::com::tools::{calc_energy_autoscaled, conv};
use crate::evs::enc::updt_tar::updt_tar;
use crate::itu::basic_ops::{
    add, div_s, extract_h, l_mac, l_mult, l_shl, mult, mult_r, norm_l, round_word, shr, sub,
};

/// `GAIN_PIT_MAX`: 1.2 in Q14.
const GAIN_PIT_MAX: i16 = 19661;

/// `lp_filt_exc_enc_fx`: low-pass filtering of the adaptive excitation `exc[exc_at + i_subfr..]`
/// (`exc_at >= 1`: the filter reads one sample before the subframe), innovation target
/// construction (`xn2`) and gain quantisation limitation. Returns the selected filter
/// (`LOW_PASS` or `FULL_BAND`); `lp_flag` is selected here in MODE1 and read in MODE2.
pub fn lp_filt_exc_enc(
    codec_mode: i16,
    core_brate: i32,
    opt_amr_wb: i16,
    coder_type: i16,
    i_subfr: i16,
    exc: &mut [i16],
    exc_at: usize,
    h1: &[i16],
    xn: &[i16],
    y1: &mut [i16],
    xn2: &mut [i16],
    l_subfr: i16,
    l_frame: i16,
    g_corr: &mut [i16],
    clip_gain: i16,
    gain_pit: &mut i16,
    lp_flag: &mut i16,
) -> i16 {
    let mut gain1: i16 = 0;
    let mut gain2: i16 = 0;
    let mut g_corr2 = [0i16; 4];
    let mut exc_tmp = [0i16; 5 * L_SUBFR as usize];
    let mut xn2_tmp = [0i16; 5 * L_SUBFR as usize];
    let mut y1_tmp = [0i16; 5 * L_SUBFR as usize];
    let mut use_prev_sf_pit_gain: i16 = 0;
    let subframe = exc_at + i_subfr as usize;

    // Select LP filtering flag
    if sub(codec_mode, MODE1) == 0 {
        if (opt_amr_wb != 0 || sub(coder_type, GENERIC) == 0 || sub(coder_type, TRANSITION) == 0)
            && core_brate < i32::from(ACELP_11K60)
        {
            *lp_flag = LOW_PASS;
        } else if core_brate >= i32::from(ACELP_11K60) && sub(coder_type, AUDIO) != 0 {
            *lp_flag = NORMAL_OPERATION;
        } else {
            *lp_flag = FULL_BAND;
        }
    }

    // Find the target energy if the adaptive exc. is not filtered
    if sub(codec_mode, MODE2) == 0 && sub(coder_type, 100) == 0 {
        use_prev_sf_pit_gain = 1;
    }
    let mut exp_ener: i16 = 0;
    let mut wtmp: i16 = 0;
    if sub(*lp_flag, FULL_BAND) == 0 || sub(*lp_flag, NORMAL_OPERATION) == 0 {
        wtmp = adpt_enr(
            codec_mode,
            &exc[subframe..],
            h1,
            y1,
            l_subfr,
            &mut gain1,
            g_corr,
            clip_gain,
            xn,
            xn2,
            &mut exp_ener,
            use_prev_sf_pit_gain,
        );
    }

    // Filter the adaptive excitation
    // Find the target energy if the adapt. exc. is filtered
    let mut exp_ener1: i16 = 0;
    let mut wtmp1: i16 = 0;
    if sub(*lp_flag, LOW_PASS) == 0 || sub(*lp_flag, NORMAL_OPERATION) == 0 {
        let (outer, centre) = if sub(codec_mode, MODE2) == 0 && sub(l_frame, L_FRAME16K) == 0 {
            (6881, 19005)
        } else {
            (5898, 20972)
        };
        for i in 0..l_subfr.max(0) as usize {
            // constants in Q15
            let mut ltmp = l_mult(outer, exc[subframe + i - 1]);
            ltmp = l_mac(ltmp, centre, exc[subframe + i]);
            ltmp = l_mac(ltmp, outer, exc[subframe + i + 1]);
            exc_tmp[i] = round_word(ltmp);
        }

        wtmp1 = adpt_enr(
            codec_mode,
            &exc_tmp,
            h1,
            &mut y1_tmp,
            l_subfr,
            &mut gain2,
            &mut g_corr2,
            clip_gain,
            xn,
            &mut xn2_tmp,
            &mut exp_ener1,
            use_prev_sf_pit_gain,
        );
    }

    if sub(exp_ener, exp_ener1) < 0 {
        wtmp = shr(wtmp, 1);
    }
    if sub(exp_ener, exp_ener1) > 0 {
        wtmp1 = shr(wtmp1, 1);
    }

    // use the best prediction (minimize quadratic error)
    let select;
    if (sub(wtmp1, wtmp) < 0 && sub(*lp_flag, NORMAL_OPERATION) == 0)
        || sub(*lp_flag, LOW_PASS) == 0
    {
        // use the LP filter for pitch excitation prediction
        select = LOW_PASS;
        let length = l_subfr.max(0) as usize;
        exc[subframe..subframe + length].copy_from_slice(&exc_tmp[..length]);
        y1[..length].copy_from_slice(&y1_tmp[..length]);
        xn2[..length].copy_from_slice(&xn2_tmp[..length]);

        if use_prev_sf_pit_gain == 0 {
            *gain_pit = gain2;
            g_corr[..4].copy_from_slice(&g_corr2);
        }
    } else {
        // no LP filter used for pitch excitation prediction
        select = FULL_BAND;
        if use_prev_sf_pit_gain == 0 {
            *gain_pit = gain1;
        }
    }

    select
}

/// `adpt_enr_fx`: the adaptive excitation energy (mantissa, its exponent in `exp_ener`), which
/// serves to decide about the filtering of the adaptive excitation. `exc` is the excitation vector
/// (Q_new), `h1` the impulse response, `y1` the zero-memory filtered adaptive excitation, `gain`
/// the subframe adaptive gain (Q14), `xn` the adaptive codebook target and `xn2` the algebraic
/// codebook target.
fn adpt_enr(
    codec_mode: i16,
    exc: &[i16],
    h1: &[i16],
    y1: &mut [i16],
    l_subfr: i16,
    gain: &mut i16,
    g_corr: &mut [i16],
    clip_gain: i16,
    xn: &[i16],
    xn2: &mut [i16],
    exp_ener: &mut i16,
    use_prev_sf_pit_gain: i16,
) -> i16 {
    let mut exc_tmp = [0i16; L_FRAME16K as usize];
    let mut xn_tmp = [0i16; L_FRAME16K as usize];

    conv(exc, h1, y1, l_subfr);

    if use_prev_sf_pit_gain == 0 {
        // `Overflow` as `corr_xy1_fx` leaves it: the operators of the whole function feed it.
        let (corrected, overflow) = corr_xy1_flagged(xn, y1, g_corr, l_subfr, codec_mode == MODE2);
        *gain = corrected;

        if sub(l_subfr, L_SUBFR) > 0 && overflow {
            for i in 0..l_subfr.max(0) as usize {
                exc_tmp[i] = mult(exc[i], 8192);
                xn_tmp[i] = mult(xn[i], 8192);
            }

            conv(&exc_tmp, h1, y1, l_subfr);
            *gain = corr_xy1(&xn_tmp, y1, g_corr, l_subfr, codec_mode == MODE2);
        }

        // clip gain, if necessary to avoid problems at decoder
        if sub(clip_gain, 1) == 0 && sub(*gain, 15565) > 0 {
            // constant in Q14
            *gain = 15565;
        }

        if sub(clip_gain, 2) == 0 && sub(*gain, 10650) > 0 {
            *gain = 10650;
        }
    }

    // find energy of new target xn2[]
    updt_tar(xn, xn2, y1, *gain, l_subfr);

    if sub(l_subfr, L_SUBFR) > 0 {
        // could possibly happen in GSC
        let ltmp = calc_energy_autoscaled(xn2, 0, l_subfr, exp_ener);
        let mut i = norm_l(ltmp);
        let ener = extract_h(l_shl(ltmp, i));
        i = sub(31, i);
        *exp_ener = sub(i, *exp_ener);
        ener
    } else {
        extract_h(dot_product12(xn2, xn2, L_SUBFR, exp_ener))
    }
}

/// `corr_xy1_fx`: the correlations between the target `xn_1` and the filtered adaptive codebook
/// excitation `y1_1` (`<y1,y1>` and `-2<xn,y1>`, as mantissa/exponent pairs in `g_corr`) and the
/// pitch gain bounded by `[0, GAIN_PIT_MAX]` (and by the pitch-contribution energy limit when
/// `norm_flag`).
#[must_use]
pub fn corr_xy1(
    xn_1: &[i16],
    y1_1: &[i16],
    g_corr: &mut [i16],
    l_subfr: i16,
    norm_flag: bool,
) -> i16 {
    corr_xy1_flagged(xn_1, y1_1, g_corr, l_subfr, norm_flag).0
}

/// [`corr_xy1`] together with the STL `Overflow` flag as the reference leaves it. The C clears
/// `Overflow` on entry and `adpt_enr_fx` reads it after the call, so the flag is whether any
/// operator since then saturated: the `L_mac` chains of the three dot products, the `shl` of the
/// gain ("saturation can occur here"), and in the energy limit the `L_mac0` chain, the rounding
/// and the final `L_shl`.
#[must_use]
pub fn corr_xy1_flagged(
    xn_1: &[i16],
    y1_1: &[i16],
    g_corr: &mut [i16],
    l_subfr: i16,
    norm_flag: bool,
) -> (i16, bool) {
    let length = l_subfr.max(0) as usize;
    let mut xn = [0i16; L_FRAME16K as usize];
    let mut y1 = [0i16; L_FRAME16K as usize];
    let (mut exp_xy, mut exp_xx, mut exp_yy, mut exp_div) = (0i16, 0i16, 0i16, 0i16);
    let mut overflow = false; // Overflow = 0

    // Find the ACELP correlations and the pitch gain

    // Compute scalar product <y1[],y1[]>
    xn[..length].copy_from_slice(&xn_1[..length]);
    y1[..length].copy_from_slice(&y1_1[..length]);
    let mut ltmp1 = dot_product12_flagged(&y1, &y1, l_subfr, &mut exp_yy, &mut overflow);

    let (yy, xy);
    if overflow {
        for i in 0..length {
            xn[i] = mult_r(xn_1[i], 4096);
            y1[i] = mult_r(y1_1[i], 4096);
        }

        ltmp1 = dot_product12_flagged(&y1, &y1, l_subfr, &mut exp_yy, &mut overflow);
        exp_yy = add(exp_yy, 6);
        yy = extract_h(ltmp1);

        // Compute scalar product <xn[],y1[]>
        let ltmp2 = dot_product12_flagged(&xn, &y1, l_subfr, &mut exp_xy, &mut overflow);
        xy = extract_h(ltmp2);
        exp_xy = add(exp_xy, 6);
    } else {
        yy = extract_h(ltmp1);

        // Compute scalar product <xn[],y1[]>
        let ltmp2 = dot_product12_flagged(&xn, &y1, l_subfr, &mut exp_xy, &mut overflow);
        xy = extract_h(ltmp2);
    }
    g_corr[0] = yy;
    g_corr[1] = exp_yy;
    // -2.0*temp1 + 0.01 is done in Gain_enc_2 function
    g_corr[2] = xy;
    g_corr[3] = exp_xy;

    // find pitch gain and bound it by [0,GAIN_PIT_MAX]
    let mut gain;
    if xy >= 0 && sub(yy | xy, 16384) != 0 {
        // compute gain = xy/yy
        let xy = shr(xy, 1); // be sure that xy < yy
        gain = div_s(xy, yy);
        let i = sub(exp_xy, exp_yy);
        gain = shl_flagged(gain, i, &mut overflow); // saturation can occur here

        gain = gain.max(0);
        gain = gain.min(GAIN_PIT_MAX); // 1.2 in Q14
    } else {
        gain = 0;
    }

    // Limit the energy of pitch contribution
    if norm_flag {
        // Compute scalar product <xn[],xn[]>
        let l_xx = dot_product12_offs_flagged(&xn, &xn, l_subfr, &mut exp_xx, 1, &mut overflow);
        let xx = round_flagged(l_xx, &mut overflow);

        // gain_p_snr = sqrt(<xn,xn>/<y1,y1>)
        let mut tmp = basop_util_divide1616_scale(xx, yy, &mut exp_div);
        exp_xx = add(sub(exp_xx, exp_yy), exp_div);
        tmp = sqrt16(tmp, &mut exp_xx);

        // Note: shl works as shl or shr.
        exp_xx = sub(exp_xx, 1);
        // ACELP_GAINS_CONST Q31
        let shifted = l_shl_flagged(mpy_32_16_1(1_717_986_944, tmp), exp_xx, &mut overflow);
        let gain_p_snr = round_flagged(shifted, &mut overflow);

        gain = gain.min(gain_p_snr);
    }

    (gain, overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 64 samples of a repeating pattern in the working range of the 12-bit scaled signals.
    fn pattern(seed: i16) -> [i16; 64] {
        let mut x = [0i16; 64];
        for (i, value) in x.iter_mut().enumerate() {
            *value = ((i as i16 * 97 + seed) % 800) - 400;
        }
        x
    }

    #[test]
    fn corr_xy1_gain_is_zero_for_a_negative_correlation() {
        let xn = pattern(3);
        let mut y1 = xn;
        for value in &mut y1 {
            *value = -*value;
        }
        let mut g_corr = [0i16; 4];
        let gain = corr_xy1(&xn, &y1, &mut g_corr, 64, false);
        assert_eq!(gain, 0);
        assert!(g_corr[0] > 0, "<y1,y1> is positive");
    }

    #[test]
    fn corr_xy1_gain_of_a_target_equal_to_the_filtered_excitation_is_one() {
        let xn = pattern(5);
        let mut g_corr = [0i16; 4];
        let (gain, overflow) = corr_xy1_flagged(&xn, &xn, &mut g_corr, 64, false);
        assert!(!overflow);
        // xy/yy = 1.0, bounded by 1.2 (Q14): 16384 within a rounding step
        assert!((i32::from(gain) - 16384).abs() <= 2, "{gain}");
        assert_eq!(g_corr[0], g_corr[2]);
        assert_eq!(g_corr[1], g_corr[3]);
    }

    #[test]
    fn corr_xy1_full_scale_input_raises_the_overflow_flag() {
        let xn = [i16::MIN; 64];
        let mut g_corr = [0i16; 4];
        let (_, overflow) = corr_xy1_flagged(&xn, &xn, &mut g_corr, 64, false);
        assert!(overflow);
    }

    #[test]
    fn lp_filter_is_selected_for_amr_wb_io_below_11k6() {
        let mut exc = [0i16; 1 + 64 + 1];
        for (i, value) in exc.iter_mut().enumerate() {
            *value = (i as i16 * 31) % 500;
        }
        let h1 = pattern(1);
        let xn = pattern(7);
        let (mut y1, mut xn2) = ([0i16; 64], [0i16; 64]);
        let mut g_corr = [0i16; 4];
        let (mut gain_pit, mut lp_flag) = (0, FULL_BAND);
        let select = lp_filt_exc_enc(
            MODE1,
            8850,
            1,
            -1,
            0,
            &mut exc,
            1,
            &h1,
            &xn,
            &mut y1,
            &mut xn2,
            64,
            256,
            &mut g_corr,
            0,
            &mut gain_pit,
            &mut lp_flag,
        );
        assert_eq!(lp_flag, LOW_PASS);
        assert_eq!(select, LOW_PASS);
    }

    #[test]
    fn full_band_is_selected_for_audio_at_a_high_rate() {
        let mut exc = [0i16; 1 + 64 + 1];
        for (i, value) in exc.iter_mut().enumerate() {
            *value = (i as i16 * 31) % 500;
        }
        let h1 = pattern(1);
        let xn = pattern(7);
        let (mut y1, mut xn2) = ([0i16; 64], [0i16; 64]);
        let mut g_corr = [0i16; 4];
        let (mut gain_pit, mut lp_flag) = (0, LOW_PASS);
        lp_filt_exc_enc(
            MODE1,
            24400,
            0,
            AUDIO,
            0,
            &mut exc,
            1,
            &h1,
            &xn,
            &mut y1,
            &mut xn2,
            64,
            256,
            &mut g_corr,
            0,
            &mut gain_pit,
            &mut lp_flag,
        );
        assert_eq!(lp_flag, FULL_BAND);
    }
}
