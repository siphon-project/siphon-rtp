//! The encoder side of the TCX long-term (harmonic) prediction: the open-loop pitch refinement,
//! the on/off decision, the gain and the LTP-filtered input (TS 26.442 `lib_enc/tcx_ltp_enc.c`;
//! TS 26.445 §5.3.3.2.6).
//!
//! `Overflow` and `Carry`: nothing here reads them.

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    ACELP_CORE, L_FRAME32K, L_FRAME_PLUS, L_INTERPOL1, L_SUBFR, M, NSUBBLOCKS, PIT_MAX_MAX, TCX_10,
    TCX_20,
};
use crate::evs::com::basop_util::{divide1616, get_scale_factor16, imult1616, sqrt16};
use crate::evs::com::syn_filt::e_util_synthesis_in_place;
use crate::evs::com::tcx_ltp::{predict_signal, tcx_ltp_get_lpc};
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::transient_detection::{
    get_tcx_avg_temporal_flatness_measure, get_tcx_maxenergy_change,
};
use crate::evs::rom::{E_ROM_INTER4_1, E_ROM_INTER6_1};
use crate::itu::basic_ops::{
    add, div_s, extract_h, extract_l, l_add, l_deposit_l, l_mac, l_msu, l_mult, l_shl, mult,
    mult_r, negate, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0};

/// `dot`: the dot product of `x` and `y` over `n` samples.
fn dot(x: &[i16], y: &[i16], n: i16) -> i32 {
    let mut acc = l_deposit_l(0);
    for i in 0..n.max(0) as usize {
        acc = l_mac0(acc, x[i], y[i]);
    }
    acc
}

/// `dot` of `wsp` against `wsp` delayed by `lag` (`wsp_at` the reference's `wsp` pointer, which
/// reaches back by the largest lag).
fn dot_lagged(wsp: &[i16], wsp_at: usize, lag: i16, n: i16) -> i32 {
    dot(&wsp[wsp_at..], &wsp[wsp_at - lag as usize..], n)
}

/// `interpolate_corr`: the correlation at the fractional lag `frac / frac_max` interpolated from
/// the integer-lag correlations `x[x_at - 3 ..= x_at + 4]`.
fn interpolate_corr(x: &[i32], x_at: usize, frac: i16, frac_max: i16) -> i32 {
    let win: &[i16] = if sub(frac_max, 6) == 0 {
        &E_ROM_INTER6_1
    } else {
        &E_ROM_INTER4_1
    };
    let (frac, frac_max) = (frac as usize, frac_max as usize);

    let mut s = l_deposit_l(0);

    let mut c = frac;
    s = l_add(s, mpy_32_16_1(x[x_at], win[c]));
    c += frac_max;
    s = l_add(s, mpy_32_16_1(x[x_at - 1], win[c]));
    c += frac_max;
    s = l_add(s, mpy_32_16_1(x[x_at - 2], win[c]));
    c += frac_max;
    s = l_add(s, mpy_32_16_1(x[x_at - 3], win[c]));

    c = frac_max - frac;
    s = l_add(s, mpy_32_16_1(x[x_at + 1], win[c]));
    c += frac_max;
    s = l_add(s, mpy_32_16_1(x[x_at + 2], win[c]));
    c += frac_max;
    s = l_add(s, mpy_32_16_1(x[x_at + 3], win[c]));
    c += frac_max;
    s = l_add(s, mpy_32_16_1(x[x_at + 4], win[c]));

    s
}

/// `tcx_ltp_pitch_search`: refine the open-loop pitch `pitch_ol` over `len` samples of the
/// weighted speech `wsp` (`wsp_at` the reference's pointer; the `pitmax + 4` samples before it
/// are read too) to the integer lag `pitch_int` and fraction `pitch_fr` maximising the
/// normalised correlation `norm_corr`, with the coded `index`.
pub fn tcx_ltp_pitch_search(
    pitch_ol: i16,
    pitch_int: &mut i16,
    pitch_fr: &mut i16,
    index: &mut i16,
    norm_corr: &mut i16,
    len: i16,
    wsp: &[i16],
    wsp_at: usize,
    pitmin: i16,
    pitfr1: i16,
    pitfr2: i16,
    pitmax: i16,
    pitres: i16,
) {
    let mut cor = [0i32; 256];
    let mut wsp2 = [0i16; L_FRAME_PLUS as usize + PIT_MAX_MAX as usize + L_INTERPOL1 as usize];

    let mut delta: i16 = 16;
    if sub(pitres, 6) == 0 {
        delta = 8;
    }

    let mut t0_min = sub(pitch_ol, shr(delta, 1));
    let mut t0_max = sub(add(t0_min, delta), 1);

    if sub(t0_min, pitmin) < 0 {
        t0_min = pitmin;
        t0_max = sub(add(t0_min, delta), 1);
    }

    if sub(t0_max, pitmax) > 0 {
        t0_max = pitmax;
        t0_min = add(sub(t0_max, delta), 1);
    }

    let t_min = sub(t0_min, L_INTERPOL1);
    let t_max = add(t0_max, L_INTERPOL1);

    // normalize wsp
    // The reference asserts len + t_max <= L_FRAME_PLUS + PIT_MAX_MAX + L_INTERPOL1.
    let first = wsp_at - t_max as usize;
    let mut s_wsp = get_scale_factor16(&wsp[first..], add(len, t_max));
    s_wsp = sub(s_wsp, 4);
    let mut t = negate(t_max);
    while t < len {
        wsp2[(t + t_max) as usize] = shl(wsp[(wsp_at as isize + t as isize) as usize], s_wsp);
        t += 1;
    }
    let w2 = t_max as usize; // `wsp = wsp2 + t_max`

    let mut n_cor = 0usize;
    let mut t = t_min;
    while t <= t_max {
        cor[n_cor] = dot_lagged(&wsp2, w2, t, len);
        n_cor += 1;
        t += 1;
    }

    let mut pt_cor = L_INTERPOL1 as usize;
    let mut cor_max = l_add(cor[pt_cor], 0);
    pt_cor += 1;
    let mut t1 = t0_min;

    let mut t = add(t0_min, 1);
    while t <= t0_max {
        if cor[pt_cor] > cor_max {
            cor_max = cor[pt_cor];
            t1 = t;
        }
        pt_cor += 1;
        t += 1;
    }

    let mut temp = dot_lagged(&wsp2, w2, 0, len);
    let mut s = norm_l(temp);
    let mut temp_m = extract_h(l_shl(temp, s));
    let mut temp_e = negate(s);

    temp = dot_lagged(&wsp2, w2 - t1 as usize, 0, len);
    s = norm_l(temp);
    temp_m = mult(temp_m, extract_h(l_shl(temp, s)));
    temp_e = sub(temp_e, s);

    temp_m = sqrt16(temp_m, &mut temp_e);

    if temp_m == 0 {
        temp_m = 1;
    }
    s = sub(norm_l(cor_max), 1);
    temp_m = divide1616(extract_h(l_shl(cor_max, s)), temp_m);
    temp_e = sub(negate(s), temp_e);

    *norm_corr = shl(temp_m, temp_e);

    if sub(t1, pitfr1) >= 0 {
        *pitch_int = t1;
        *pitch_fr = 0;

        *index = add(
            sub(t1, pitfr1),
            extract_l(l_mac0(
                l_mult0(sub(pitfr2, pitmin), pitres),
                sub(pitfr1, pitfr2),
                shr(pitres, 1),
            )),
        );

        return;
    }

    // Search fractional pitch with 1/4 subsample resolution: search the fractions around t0
    // and choose the one which maximizes the interpolated normalized correlation.

    // `pt_cor = cor + L_INTERPOL1 - t0_min`: indexed below by `pt_cor + t`
    let pt_cor = L_INTERPOL1 as isize - t0_min as isize;
    let at = |t: i16| (pt_cor + t as isize) as usize;
    let mut t0 = t1;

    let mut step: i16 = 1;
    if sub(t0, pitfr2) >= 0 {
        step = 2;
    }
    let mut fraction = step;

    if sub(t0, t0_min) == 0 {
        // Limit case
        fraction = 0;
        cor_max = interpolate_corr(&cor, at(t0), fraction, pitres);
    } else {
        // Process negative fractions
        t0 = sub(t0, 1);
        cor_max = interpolate_corr(&cor, at(t0), fraction, pitres);

        let mut i = add(fraction, step);
        while i < pitres {
            let temp = interpolate_corr(&cor, at(t0), i, pitres);

            if crate::itu::basic_ops::l_sub(temp, cor_max) > 0 {
                cor_max = l_add(temp, 0);
                fraction = i;
            }
            i += step;
        }
    }

    let mut i: i16 = 0;
    while i < pitres {
        // Process positive fractions
        let temp = interpolate_corr(&cor, at(t1), i, pitres);

        if crate::itu::basic_ops::l_sub(temp, cor_max) > 0 {
            cor_max = l_add(temp, 0);
            fraction = i;
            t0 = t1;
        }
        i += step;
    }

    *pitch_int = t0;
    *pitch_fr = fraction;

    if sub(t0, pitfr2) >= 0 {
        *index = add(
            extract_l(l_mac0(
                l_mult0(sub(t0, pitfr2), shr(pitres, 1)),
                sub(pitfr2, pitmin),
                pitres,
            )),
            shr(fraction, 1),
        );
    } else {
        *index = add(imult1616(sub(t0, pitmin), pitres), fraction);
    }
}

/// `tcx_ltp_find_gain`: the gain of `pred_speech` against `speech` (`l_frame` samples) quantized
/// to the 3-bit LTP gain `gain_index` and its dequantized value `gain`.
fn tcx_ltp_find_gain(
    speech: &[i16],
    pred_speech: &[i16],
    l_frame: i16,
    gain: &mut i16,
    gain_index: &mut i16,
) {
    let mut s1 = sub(get_scale_factor16(speech, l_frame), 4);
    let mut s2 = sub(get_scale_factor16(pred_speech, l_frame), 4);

    // Find gain
    let mut corr = l_deposit_l(0);
    let mut ener = l_deposit_l(1);

    for i in 0..l_frame.max(0) as usize {
        let tmp = shl(pred_speech[i], s2);
        corr = l_mac0(corr, shl(speech[i], s1), tmp);
        ener = l_mac0(ener, tmp, tmp);
    }

    s1 = sub(1, add(s1, s2));
    s2 = sub(1, shl(s2, 1));

    let mut tmp = sub(norm_l(corr), 1);
    corr = l_shl(corr, tmp);
    s1 = sub(s1, tmp);

    tmp = norm_l(ener);
    ener = l_shl(ener, tmp);
    s2 = sub(s2, tmp);

    let mut g = divide1616(round_word(corr), round_word(ener));
    g = shl(g, sub(s1, s2));

    // Quantize gain
    g = shr(sub(g, 0x1000), 13);
    g = g.max(-1);

    *gain_index = g;

    // Dequantize gain
    *gain = imult1616(add(g, 1), 0x1400);
}

/// `tcx_ltp_encode`: the TCX LTP analysis of the frame at `speech_at` of `st.buf_speech_enc`
/// (with `wsp_at` into `st.buf_wspeech_enc` and `speech_ltp_at` into `st.buf_speech_ltp`, the
/// reference's `speech`, `wsp` and `speech_ltp` pointers, which are read back by up to the
/// pitch maximum): decide whether LTP is on, find its pitch, gain and bits, and filter the
/// frame into `speech_ltp`. The pitch, gain and past values are those of `st`, as at both the
/// reference's calls. `ltp_param` (`LTPSIZE` values) and `ltp_bits` are the reference's
/// `ltp_param` and `ltp_bits` pointers: the state's own `tcxltp_param` / `tcxltp_bits` at the
/// call of `core_encode_openloop` (see [`tcx_ltp_encode`]), a slot of the parameter list and a
/// local at the call of `core_signal_analysis_high_bitrate`. `wsp_in_speech` says that the
/// reference's `wsp` pointer points into `st.buf_speech_enc` (the MODE2 call of
/// `core_signal_analysis_high_bitrate` passes the speech) rather than into the weighted speech
/// `st.buf_wspeech_enc` (`core_encode_openloop`). `a` is the LPC filter of the frame (`None`:
/// estimated).
pub fn tcx_ltp_encode_into(
    st: &mut EncoderState,
    tcxltp_on: i8,
    tcx_only: i8,
    tcx_mode: i16,
    l_frame: i16,
    l_subfr: i16,
    speech_at: usize,
    speech_ltp_at: usize,
    wsp_at: usize,
    top: i16,
    last_core: i16,
    pitmin: i16,
    pitfr1: i16,
    pitfr2: i16,
    pitmax: i16,
    pitres: i16,
    side_info_only: i8,
    a: Option<&[i16]>,
    lpcorder: i16,
    wsp_in_speech: bool,
    ltp_param: &mut [i16],
    ltp_bits: &mut i16,
) {
    let st = &mut *st;
    let speech = &st.buf_speech_enc;
    let speech_ltp = &mut st.buf_speech_ltp;
    let lf = l_frame as usize;
    let order = lpcorder as usize;
    let mut pred_speech = [0i16; L_FRAME32K as usize];
    let mut norm_corr: i16 = 0;
    let mut buf_zir = [0i16; M as usize + L_SUBFR as usize];
    let mut aest = [0i16; M as usize + 1];

    // Reset memory if past frame is acelp
    if last_core == ACELP_CORE {
        st.tcxltp_pitch_int_past = l_frame;
        st.tcxltp_pitch_fr_past = 0;
        st.tcxltp_gain_past = 0;
    }

    // By default, LTP is off
    ltp_param[0] = 0;

    if tcxltp_on != 0 || side_info_only != 0 {
        let mut is_tcx10: i8 = 0;
        if sub(tcx_mode, TCX_10) == 0 {
            is_tcx10 = 1;
        }

        // Find pitch lag
        tcx_ltp_pitch_search(
            top,
            &mut st.tcxltp_pitch_int,
            &mut st.tcxltp_pitch_fr,
            &mut ltp_param[1],
            &mut norm_corr,
            l_frame,
            if wsp_in_speech {
                &st.buf_speech_enc[..]
            } else {
                &st.buf_wspeech_enc[..]
            },
            wsp_at,
            pitmin,
            pitfr1,
            pitfr2,
            pitmax,
            pitres,
        );

        let mut n_prev_subblocks = extract_h(l_mac(
            0x17fff,
            NSUBBLOCKS,
            div_s(st.tcxltp_pitch_int, l_frame),
        ));
        n_prev_subblocks = add(n_prev_subblocks.min(NSUBBLOCKS), 1);

        let temp_flatness = get_tcx_avg_temporal_flatness_measure(
            &st.transient_detection,
            NSUBBLOCKS,
            n_prev_subblocks,
        );

        let max_energy_change = get_tcx_maxenergy_change(
            &st.transient_detection,
            is_tcx10,
            NSUBBLOCKS,
            n_prev_subblocks,
        );

        // Switch LTP on
        if (tcx_only == 0
            && sub(tcx_mode, TCX_20) == 0
            && sub(mult(norm_corr, st.tcxltp_norm_corr_past), 0x2000) > 0
            && sub(temp_flatness, 448 /* 3.5f Q7 */) < 0)
            || (tcx_only != 0
                && sub(tcx_mode, TCX_10) == 0
                && sub(norm_corr.max(st.tcxltp_norm_corr_past), 0x4000) > 0
                && sub(max_energy_change, 448 /* 3.5f Q7 */) < 0)
            || (
                // Use LTP for lower correlation when pitch lag is big,
                // L_frame*(1.2f-norm_corr) < pitch_int <=> norm_corr > 1.2f-pitch_int/L_frame
                tcx_only != 0
                    && sub(norm_corr, 14418 /* 0.44f Q15 */) > 0
                    && l_msu(
                        l_mult(l_frame, sub(19661 /* 1.2f Q14 */, shr(norm_corr, 1))),
                        st.tcxltp_pitch_int,
                        1 << 14,
                    ) < 0
            )
            || (tcx_only != 0
                && sub(tcx_mode, TCX_20) == 0
                && sub(norm_corr, 14418 /* 0.44f Q15 */) > 0
                && (sub(temp_flatness, 768 /* 6.0f Q7 */) < 0
                    || (sub(temp_flatness, 896 /* 7.0f Q7 */) < 0
                        && sub(max_energy_change, 2816 /* 22.0f Q7 */) < 0)))
        {
            ltp_param[0] = 1;
        }
    }

    if ltp_param[0] != 0 {
        // Find predicted signal
        predict_signal(
            speech,
            speech_at,
            &mut pred_speech,
            st.tcxltp_pitch_int,
            st.tcxltp_pitch_fr,
            pitres,
            l_frame,
        );

        // Find gain
        tcx_ltp_find_gain(
            &speech[speech_at..],
            &pred_speech,
            l_frame,
            &mut st.tcxltp_gain,
            &mut ltp_param[2],
        );

        // Total number of bits for LTP
        if add(ltp_param[2], 1) != 0 {
            // gain > 0
            *ltp_bits = 12;
        } else {
            // gain <= 0 -> turn off LTP
            ltp_param[0] = 0;
        }
    }

    if ltp_param[0] == 0 {
        // No LTP -> set everything to zero
        st.tcxltp_pitch_int = l_frame;
        st.tcxltp_pitch_fr = 0;
        ltp_param[1] = 0;
        pred_speech[..lf].fill(0);
        st.tcxltp_gain = 0;
        ltp_param[2] = 0;

        *ltp_bits = 0;
        if tcxltp_on != 0 || side_info_only != 0 {
            *ltp_bits = 1;
        }
    }

    if side_info_only != 0 {
        st.tcxltp_gain = 0;
    }

    let gain = st.tcxltp_gain;
    let lsub = l_subfr as usize;
    if st.tcxltp_gain_past == 0 && gain == 0 {
        speech_ltp[speech_ltp_at..speech_ltp_at + lsub]
            .copy_from_slice(&speech[speech_at..speech_at + lsub]);
    } else if st.tcxltp_gain_past == 0 {
        let mut alpha: i16 = 0;

        // step = 1.f/(float)(L_subfr);
        let mut step = shl(2, norm_s(l_subfr));
        if (l_subfr & sub(l_subfr, 1)) != 0 {
            step = mult_r(step, 26214 /* 64.f/80.f Q15 */);
        }

        for n in 0..lsub {
            speech_ltp[speech_ltp_at + n] = sub(
                speech[speech_at + n],
                mult_r(gain, mult_r(alpha, pred_speech[n])),
            );
            alpha = add(alpha, step);
        }
    } else {
        let a: &[i16] = match a {
            Some(a) => a,
            None => {
                tcx_ltp_get_lpc(&speech[speech_at - lf..], l_frame, &mut aest, lpcorder);
                &aest
            }
        };

        if gain > 0 {
            predict_signal(
                speech,
                speech_at - order,
                &mut buf_zir,
                st.tcxltp_pitch_int,
                st.tcxltp_pitch_fr,
                pitres,
                lpcorder,
            );
        } else {
            buf_zir[..order].fill(0);
        }

        for n in 0..order {
            buf_zir[n] = add(
                sub(
                    speech_ltp[speech_ltp_at + n - order],
                    speech[speech_at + n - order],
                ),
                mult_r(gain, buf_zir[n]),
            );
        }

        let (mem, zir) = buf_zir.split_at_mut(order);

        zir[..lsub].fill(0);

        e_util_synthesis_in_place(0, a, zir, l_subfr, mem, 0, lpcorder);

        let mut alpha: i16 = 0x7FFF;
        // step = 1.f/(float)(L_subfr/2);
        let mut step = shl(4, norm_s(l_subfr));
        if (l_subfr & sub(l_subfr, 1)) != 0 {
            step = mult_r(step, 26214 /* 64.f/80.f Q15 */);
        }

        for value in &mut zir[lsub / 2..lsub] {
            *value = mult_r(*value, alpha);
            alpha = sub(alpha, step);
        }

        for n in 0..lsub {
            speech_ltp[speech_ltp_at + n] = add(
                sub(speech[speech_at + n], mult_r(gain, pred_speech[n])),
                zir[n],
            );
        }
    }

    if side_info_only != 0 || gain == 0 {
        speech_ltp[speech_ltp_at + lsub..speech_ltp_at + lf]
            .copy_from_slice(&speech[speech_at + lsub..speech_at + lf]);
    } else {
        for n in lsub..lf {
            speech_ltp[speech_ltp_at + n] = sub(speech[speech_at + n], mult(gain, pred_speech[n]));
        }
    }

    // Update
    st.tcxltp_pitch_int_past = st.tcxltp_pitch_int;
    st.tcxltp_pitch_fr_past = st.tcxltp_pitch_fr;
    st.tcxltp_gain_past = st.tcxltp_gain;
    st.tcxltp_norm_corr_past = norm_corr;
}

/// `tcx_ltp_encode` as `core_encode_openloop` calls it: `ltp_param` and `ltp_bits` are the
/// state's own `tcxltp_param` and `tcxltp_bits` (see [`tcx_ltp_encode_into`]).
pub fn tcx_ltp_encode(
    st: &mut EncoderState,
    tcxltp_on: i8,
    tcx_only: i8,
    tcx_mode: i16,
    l_frame: i16,
    l_subfr: i16,
    speech_at: usize,
    speech_ltp_at: usize,
    wsp_at: usize,
    top: i16,
    last_core: i16,
    pitmin: i16,
    pitfr1: i16,
    pitfr2: i16,
    pitmax: i16,
    pitres: i16,
    side_info_only: i8,
    a: Option<&[i16]>,
    lpcorder: i16,
) {
    let mut ltp_param = st.tcxltp_param;
    let mut ltp_bits = st.tcxltp_bits;
    tcx_ltp_encode_into(
        st,
        tcxltp_on,
        tcx_only,
        tcx_mode,
        l_frame,
        l_subfr,
        speech_at,
        speech_ltp_at,
        wsp_at,
        top,
        last_core,
        pitmin,
        pitfr1,
        pitfr2,
        pitmax,
        pitres,
        side_info_only,
        a,
        lpcorder,
        false,
        &mut ltp_param,
        &mut ltp_bits,
    );
    st.tcxltp_param = ltp_param;
    st.tcxltp_bits = ltp_bits;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dot_product_of_two_vectors_accumulates_without_the_fractional_shift() {
        assert_eq!(dot(&[1, 2, 3], &[4, 5, 6], 3), 32);
        assert_eq!(dot(&[1, 2, 3], &[4, 5, 6], 0), 0);
    }

    #[test]
    fn the_pitch_search_returns_an_integer_lag_above_the_fractional_range() {
        // a periodic signal of period 120 (above `pitfr1`: integer lags only)
        let mut wsp = vec![0i16; 1400];
        for (i, value) in wsp.iter_mut().enumerate() {
            *value = ((i % 120) as i16 - 60) * 100;
        }
        let (mut pitch_int, mut pitch_fr, mut index, mut norm_corr) = (0, -1, 0, 0);
        tcx_ltp_pitch_search(
            120,
            &mut pitch_int,
            &mut pitch_fr,
            &mut index,
            &mut norm_corr,
            256,
            &wsp,
            700,
            34,
            92,
            160,
            231,
            4,
        );
        assert_eq!((pitch_int, pitch_fr), (120, 0));
        assert!(norm_corr > 0x6000, "{norm_corr}");
    }

    #[test]
    fn the_gain_of_a_prediction_equal_to_the_signal_quantizes_to_the_top_step() {
        let speech: Vec<i16> = (0..256).map(|i| ((i * 37) % 2000 - 1000) as i16).collect();
        let (mut gain, mut gain_index) = (0, 0);
        tcx_ltp_find_gain(&speech, &speech, 256, &mut gain, &mut gain_index);
        assert!((0..=7).contains(&gain_index));
        assert_eq!(gain, (gain_index + 1) * 0x1400);
    }
}
