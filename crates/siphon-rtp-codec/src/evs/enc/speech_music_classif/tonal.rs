//! TS 26.442 `lib_enc/speech_music_classif_fx.c`: the context based improvement of the first and
//! second stage speech / music decision on stable tonal signals (`tonal_context_improv_fx`) and the
//! detection of sparse spectra (`detect_sparseness_fx`, with `order_spectrum_fx`).
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{HANG_LEN_INIT, MODE2, WB};
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::tools::{copy32, mean, set16, sort_32, std_dev, sum16, sum32};
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_shr,
    l_sub, mult, mult_r, norm_l, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::mac_r;

/// `tonality = max / avg` of a sorted spectrum part (Q15): `sort_max` / `sort_avg`, both of scaling
/// `qx`; when the average is 0 the maximum itself, rescaled.
fn tonality_ratio(sort_max: i32, sort_avg: i32, qx: i16) -> i32 {
    if sort_avg != 0 {
        let mut expa = norm_l(sort_max);
        let mut fraca = extract_h(l_shl(sort_max, expa));
        expa = sub(30, add(expa, qx));
        let mut expb = norm_l(sort_avg);
        let fracb = extract_h(l_shl(sort_avg, expb));
        expb = sub(30, add(expb, qx));
        let scale = shr(sub(fracb, fraca), 15);
        fraca = shl(fraca, scale);
        expa = sub(expa, scale);
        let tmp = div_s(fraca, fracb);
        let exp = sub(expa, expb);
        l_shl(i32::from(tmp), exp)
    } else {
        l_shl(sort_max, sub(15, qx)) // Q15
    }
}

/// `0.2 * log10` of a tonality, in Q14: `round(L_shl(Mpy_32_16(exp, log2, 15783), 11))`.
fn tonality_log(tonality: i32) -> i16 {
    let exp = norm_l(tonality);
    let tmp = log2_norm_lc(l_shl(tonality, exp)); // 15
    let exp = sub(30, add(exp, 16));
    let l_tmp = mpy_32_16(exp, tmp, 15783); // 19: 3945, 0.2 * log10(2), Q18
    round_word(l_shl(l_tmp, 11)) // 14
}

/// `tonal_context_improv_fx`: from the tonality of the energy spectrum `ps` (the peak over the
/// average of three parts of it, scaling `qx`) and its long term evolution, force the decisions to
/// speech for stable tonal signals (a hangover of 6 frames) and track the long term music and
/// speech states.
#[allow(clippy::too_many_lines)]
pub(super) fn tonal_context_improv(
    st: &mut EncoderState,
    ps: &[i32],
    sp_aud_decision1: &mut i16,
    sp_aud_decision2: &mut i16,
    vad_flag: i16,
    pitch: &[i16],
    voicing: &[i16],
    voi_fv: i16,
    cor_map_sum_fv: i16,
    lpc_err: i16,
    qx: i16,
) {
    let mut sort_val = [0i32; 80];

    if sub(st.last_codec_mode, MODE2) == 0 {
        set16(&mut st.tonality2_buf, 0, HANG_LEN_INIT);
        set16(&mut st.tonality3_buf, 0, HANG_LEN_INIT);
        set16(&mut st.lpc_err_buf, 0, HANG_LEN_INIT);
        st.lt_music_hangover = 0;
        st.lt_music_state = 0;
        st.lt_speech_state = 0;
        st.lt_speech_hangover = 0;
    }

    copy32(ps, &mut sort_val, 80);

    sort_32(&mut sort_val, 0, 19);
    let tonality1 = tonality_ratio(l_add(sort_val[19], 0), sum32(&sort_val[0..], 10), qx);

    sort_32(&mut sort_val, 20, 39);
    let tonality2 = tonality_ratio(sort_val[39], sum32(&sort_val[20..], 10), qx);

    sort_32(&mut sort_val, 40, 79);
    let tonality3 = tonality_ratio(sort_val[79], sum32(&sort_val[40..], 20), qx);

    let tonality = tonality1.max(tonality2).max(tonality3);

    let mut l_tmp = l_mult(voicing[0], 10923);
    l_tmp = l_mac(l_tmp, voicing[1], 10923);
    let voi_mean = mac_r(l_tmp, voicing[2], 10923); // Q15

    if sub(st.hangover_cnt, 10) == 0 && sub(vad_flag, 1) == 0 {
        st.lt_voicing = round_word(l_mac(l_mult(3277, st.lt_voicing), 29491, voi_mean));
        st.lt_corr = round_word(l_mac(l_mult(3277, st.lt_corr), 29491, st.old_corr));
        st.lt_tonality = l_add(
            mult_32_16(st.lt_tonality, 3277),
            mult_32_16(tonality, 29491),
        );
    } else {
        st.lt_voicing = round_word(l_mac(l_mult(22938, st.lt_voicing), 9830, voi_mean));
        st.lt_corr = round_word(l_mac(l_mult(22938, st.lt_corr), 9830, st.old_corr));
        st.lt_tonality = l_add(
            mult_32_16(st.lt_tonality, 16384),
            mult_32_16(tonality, 16384),
        );
    }

    let mut lt_pitch_diff = abs_s(sub(st.lt_corr_pitch[0], pitch[0]));
    lt_pitch_diff = add(lt_pitch_diff, abs_s(sub(st.lt_corr_pitch[1], pitch[0])));
    lt_pitch_diff = add(lt_pitch_diff, abs_s(sub(st.lt_corr_pitch[2], pitch[0])));

    st.lt_corr_pitch[0] = st.lt_corr_pitch[1];
    st.lt_corr_pitch[1] = st.lt_corr_pitch[2];
    st.lt_corr_pitch[2] = pitch[0];

    st.lt_old_mode[0] = st.lt_old_mode[1];
    st.lt_old_mode[1] = st.lt_old_mode[2];

    if *sp_aud_decision1 == 1
        && l_sub(tonality1.min(tonality2).min(tonality3), 1_638_400) > 0
        && l_sub(l_add(tonality1, tonality2), 6_553_600) > 0
        && l_sub(l_add(tonality2, tonality3), 6_553_600) > 0
        && l_sub(l_add(tonality1, tonality3), 6_553_600) > 0
        && l_sub(st.lt_tonality, 655_360_000) < 0
        && ((l_sub(st.lt_tonality, 32_768_000) > 0 && sub(st.lt_voicing.max(voi_mean), 32440) > 0)
            || (l_sub(st.lt_tonality, 49_152_000) > 0 && sub(st.lt_corr, 32440) > 0)
            || (l_sub(st.lt_tonality, 98_304_000) > 0 && sub(st.lowrate_pitch_gain, 15729) > 0)
            || (lt_pitch_diff == 0 && sub(st.lowrate_pitch_gain, 14582) > 0))
    {
        if sub(sum16(&st.lt_old_mode, 2), 2) < 0 {
            *sp_aud_decision1 = 0;
            *sp_aud_decision2 = 0;
            if st.lt_hangover == 0 {
                st.lt_hangover = 6;
            }
        }
    } else if st.lt_hangover > 0 {
        *sp_aud_decision1 = 0;
        *sp_aud_decision2 = 0;
        st.lt_hangover = sub(st.lt_hangover, 1);
    }

    let last = HANG_LEN_INIT as usize - 1;
    st.tonality2_buf.copy_within(1..=last, 0);
    st.tonality2_buf[last] = tonality_log(tonality2); // 14
    let t2 = std_dev(&st.tonality2_buf, HANG_LEN_INIT); // 14

    st.tonality3_buf.copy_within(1..=last, 0);
    st.tonality3_buf[last] = tonality_log(tonality3); // 14
    let t3 = std_dev(&st.tonality3_buf, HANG_LEN_INIT); // 14

    let t_l = tonality_log(st.lt_tonality); // 14

    st.lpc_err_buf.copy_within(1..=last, 0);
    st.lpc_err_buf[last] = lpc_err;
    let err = std_dev(&st.lpc_err_buf, HANG_LEN_INIT);

    let cor = sub(voi_fv, cor_map_sum_fv).max(0); // 15
    let dft = abs_s(sub(st.tonality2_buf[last], st.tonality3_buf[last])); // 14

    if sub(*sp_aud_decision1, 1) == 0
        && st.lt_music_state == 0
        && st.lt_music_hangover == 0
        && sub(t2, 8847) < 0
        && sub(t2, 4260) > 0
        && sub(t3, 3604) > 0
        && sub(t_l, 8847) < 0
        && sub(t_l, 4260) > 0
        && sub(err, 8192) > 0
    {
        st.lt_music_state = 1;
        st.lt_music_hangover = 6;
    } else if sub(st.lt_music_state, 1) == 0
        && st.lt_music_hangover == 0
        && sub(t2, 5571) < 0
        && sub(t3, 4260) < 0
        && sub(t_l, 7373) < 0
    {
        st.lt_music_state = 0;
        st.lt_music_hangover = 6;
    }

    if st.lt_music_hangover > 0 {
        st.lt_music_hangover = sub(st.lt_music_hangover, 1);
    }

    if sub(*sp_aud_decision1, 1) == 0
        && st.lt_speech_state == 0
        && st.lt_speech_hangover == 0
        && sub(cor, 13107) > 0
        && sub(dft, 1638) < 0
        && sub(shr(voi_fv, 1), add(cor_map_sum_fv, 1966)) > 0
        && sub(t2, shr(cor, 1)) < 0
        && sub(t3, shr(cor, 1)) < 0
        && sub(t_l, shr(cor, 1)) < 0
        && sub(cor_map_sum_fv, cor) < 0
        && sub(voi_fv, cor) > 0
        && sub(voi_fv, 24903) > 0
    {
        st.lt_speech_state = 1;
        st.lt_speech_hangover = 6;
    } else if sub(st.lt_speech_state, 1) == 0 && st.lt_speech_hangover == 0 && sub(cor, 13107) < 0 {
        st.lt_speech_state = 0;
        st.lt_speech_hangover = 6;
    }

    if st.lt_speech_hangover > 0 {
        st.lt_speech_hangover = sub(st.lt_speech_hangover, 1);
    }

    // the reference has one branch for decision1 == 1 and one for decision1 == 0, both setting
    // both decisions to speech
    if (sub(*sp_aud_decision1, 1) == 0 || *sp_aud_decision1 == 0) && sub(st.lt_speech_state, 1) == 0
    {
        *sp_aud_decision1 = 0;
        *sp_aud_decision2 = 0;
    }

    st.lt_old_mode[2] = *sp_aud_decision1;
}

/// `order_spectrum_fx`: order the first `len` values of `vec` by selection from both ends at once:
/// the maxima to the front in descending order, the minima to the back.
fn order_spectrum(vec: &mut [i16], len: i16) {
    let len_2 = shr(len, 1);
    for i in 0..len_2 {
        let mut imax = i;
        let mut imin = i;
        let mut smax = vec[i as usize];
        let mut smin = vec[i as usize];
        let end = sub(len, i);

        for j in i..end {
            if sub(vec[j as usize], smax) > 0 {
                smax = vec[j as usize];
                imax = j;
            } else if sub(vec[j as usize], smin) < 0 {
                smin = vec[j as usize];
                imin = j;
            }
        }

        let tmp = vec[i as usize];
        vec[i as usize] = smax;
        vec[imax as usize] = tmp;

        if sub(imin, i) == 0 {
            imin = imax;
        }

        let end_1 = sub(end, 1);
        let tmp = vec[end_1 as usize];
        vec[end_1 as usize] = smin;
        vec[imin as usize] = tmp;
    }
}

/// `detect_sparseness_fx`: at 13.2 kbit/s (WB / SWB) detect sparse spectra (the number of the
/// strongest bins holding 3/4 of the energy) and switch them to the generic audio coder
/// (`sp_aud_decision1 = 0`, `sp_aud_decision2 = 1`).
#[allow(clippy::too_many_lines)]
pub(super) fn detect_sparseness(
    st: &mut EncoderState,
    local_vad_he_sad: i16,
    sp_aud_decision1: &mut i16,
    sp_aud_decision2: &mut i16,
    voi_fv: i16,
) {
    let mut s1 = [0i16; 128];
    let mut hb_sp_high_flag: i16 = 0;
    let mut lb_sp_high_flag: i16 = 0;
    let mut mlpe: i16 = 0;
    let mut mv: i16 = 0;
    let hang = HANG_LEN_INIT as usize;

    s1.copy_from_slice(&st.lg_bin_e[..128]);

    let mut l_tmp = l_deposit_l(0);
    for value in &mut s1[..80] {
        if *value < 0 {
            *value = 0;
        }
        l_tmp = l_add(l_tmp, l_deposit_l(*value));
    }

    let mut l_tmp1 = l_deposit_l(0);
    for value in &mut s1[80..128] {
        if *value < 0 {
            *value = 0;
        }
        l_tmp1 = l_add(l_tmp1, l_deposit_l(*value));
    }

    let sumh = extract_l(l_shr(l_tmp1, 7)); // Q0
    let sum = add(extract_l(l_shr(l_tmp, 7)), sumh); // Q0

    order_spectrum(&mut s1, 128);

    let mut j: i16 = 0;
    l_tmp = 0;
    l_tmp1 = l_deposit_l(mult(sum, 24576));
    for i in 0..128i16 {
        l_tmp = l_add(l_tmp, l_deposit_l(s1[i as usize]));
        if l_sub(l_shr(l_tmp, 7), l_tmp1) > 0 {
            j = i;
            break;
        }
    }

    st.sparse_buf.copy_within(1..hang, 0);
    let sparse = j;
    st.sparse_buf[hang - 1] = sparse;

    if sub(st.bwidth, WB) == 0 {
        let mut msp: i16 = 0;
        for i in 0..8 {
            msp = add(msp, st.sparse_buf[i]);
        }
        msp = shl(msp, 5); // Q8

        if st.last_vad_spa == 0 {
            set16(&mut st.sparse_buf, sparse, HANG_LEN_INIT - 1);
            st.lt_sparse = sparse;
        } else {
            let mut tmp_buf = [0i16; 4];
            for i in 0..hang {
                for j in 0..4usize {
                    if sub(st.sparse_buf[i], tmp_buf[j]) > 0 {
                        tmp_buf.copy_within(j..3, j + 1);
                        tmp_buf[j] = st.sparse_buf[i];
                        break;
                    }
                }
            }
            let mut tmp = shl(sum16(&tmp_buf, 4), 5);
            tmp = shl(sub(msp, tmp), 1);
            tmp = sub(tmp, st.lt_sparse);
            st.lt_sparse = add(st.lt_sparse, shr(tmp, 2)); // Q8
        }

        s1[..48].copy_from_slice(&st.lg_bin_e[80..128]);
        order_spectrum(&mut s1, 48);

        st.hf_spar_buf.copy_within(1..hang, 0);

        let mut l_tmp = l_deposit_l(0);
        for value in &mut s1[..5] {
            if *value < 0 {
                *value = 0;
            }
            l_tmp = l_add(l_tmp, i32::from(*value));
        }

        let mut tmp = extract_l(l_shr(l_tmp, 7));
        if tmp == 0 {
            st.hf_spar_buf[hang - 1] = 0;
        } else {
            st.hf_spar_buf[hang - 1] = div_s(tmp, sumh);
        }

        tmp = 0;
        for i in 0..8 {
            tmp = add(tmp, shr(st.hf_spar_buf[i], 3));
        }
        if sub(tmp, 6554) > 0 {
            hb_sp_high_flag = 1;
        }

        s1[..60].copy_from_slice(&st.lg_bin_e[..60]);
        order_spectrum(&mut s1, 60);

        let mut l_tmp = l_deposit_l(0);
        let mut l_tmp1 = l_deposit_l(0);
        for value in &mut s1[..5] {
            if *value < 0 {
                *value = 0;
            }
            l_tmp = l_add(l_tmp, i32::from(*value));
        }
        for value in &mut s1[5..60] {
            if *value < 0 {
                *value = 0;
            }
            l_tmp1 = l_add(l_tmp1, i32::from(*value));
        }

        let mut tmp = extract_l(l_shr(l_tmp, 7));
        if tmp != 0 {
            tmp = div_s(tmp, add(tmp, extract_l(l_shr(l_tmp1, 7))));
            if sub(tmp, 5898) > 0 {
                lb_sp_high_flag = 1;
            }
        }

        st.lpe_buf.copy_within(1..hang, 0);
        st.lpe_buf[hang - 1] = st.past_eps_p2;

        mlpe = 0;
        for i in 0..8 {
            mlpe = add(mlpe, shr(st.lpe_buf[i], 3));
        }

        st.voicing_buf.copy_within(1..hang, 0);
        st.voicing_buf[hang - 1] = voi_fv;

        mv = 0;
        for i in 0..8 {
            mv = add(mv, shr(st.voicing_buf[i], 3));
        }
    }

    if sub(*sp_aud_decision1, 1) == 0 {
        let mut tmp: i16 = 91;
        if sub(st.bwidth, WB) == 0 {
            tmp = 90;
        }

        if sub(sparse, tmp) > 0 {
            *sp_aud_decision1 = 0;
            *sp_aud_decision2 = 1;
            st.gsc_hangover = 1;
        } else if sub(st.gsc_hangover, 1) == 0 {
            if sub(sparse, 85) > 0 {
                *sp_aud_decision1 = 0;
                *sp_aud_decision2 = 1;
            } else {
                let mut tmp: i16 = 0;
                for i in 0..st.gsc_cnt as usize {
                    tmp = add(tmp, st.sparse_buf[hang - 1 - st.gsc_cnt as usize + i]);
                }
                let tmp1 = div_s(1, st.gsc_cnt);
                tmp = mult(tmp, tmp1);
                if sub(abs_s(sub(sparse, tmp)), 7) < 0 {
                    *sp_aud_decision1 = 0;
                    *sp_aud_decision2 = 1;
                }
            }
        }

        if sub(st.bwidth, WB) == 0 {
            if sub(st.lt_sparse, 15360) > 0
                && sub(sparse, 50) > 0
                && sub(mlpe, -1331) < 0
                && sub(mv, 27853) > 0
                && lb_sp_high_flag == 0
                && ((hb_sp_high_flag == 0 && sub(sumh, mult_r(4915, sum)) > 0)
                    || sub(sumh, mult_r(4915, sum)) <= 0)
            {
                *sp_aud_decision1 = 0;
                *sp_aud_decision2 = 1;
                st.gsc_hangover = 1;
            } else if sub(st.gsc_hangover, 1) == 0
                && !(*sp_aud_decision1 == 0 && *sp_aud_decision2 == 1)
            {
                let start = hang - 1 - st.gsc_cnt as usize;
                if sub(
                    abs_s(sub(sparse, mean(&st.sparse_buf[start..], st.gsc_cnt))),
                    7,
                ) < 0
                {
                    *sp_aud_decision1 = 0;
                    *sp_aud_decision2 = 1;
                }
            }
        }
    }

    if *sp_aud_decision1 == 0 && sub(*sp_aud_decision2, 1) == 0 {
        st.gsc_cnt = add(st.gsc_cnt, 1);
        if sub(st.gsc_cnt, 7) > 0 {
            st.gsc_cnt = 7;
        }
    } else {
        st.gsc_cnt = 0;
        st.gsc_hangover = 0;
    }

    st.last_vad_spa = local_vad_he_sad;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_spectrum_is_ordered_with_the_maxima_first() {
        let mut vec = [5i16, 1, 9, 3, 7, 2, 8, 4];
        order_spectrum(&mut vec, 8);
        // the first half holds the maxima descending, the second half the minima descending
        assert_eq!(&vec[..4], &[9, 8, 7, 5]);
        assert!(vec[4..].iter().all(|&v| v <= 5));
    }

    #[test]
    fn the_tonality_of_a_flat_part_is_its_peak_over_the_mean() {
        // 10 equal values 1000 (Q0): max / avg where avg is the sum of 10: ratio ~ 1/10 in Q15
        let ratio = tonality_ratio(1000, 10_000, 0);
        assert!((3200..3300).contains(&ratio), "{ratio}");
    }

    #[test]
    fn a_silent_context_keeps_the_decisions() {
        let mut st = Box::new(EncoderState::zeroed());
        let ps = [1i32 << 14; 80];
        let (mut d1, mut d2) = (1, 1);
        tonal_context_improv(
            &mut st,
            &ps,
            &mut d1,
            &mut d2,
            1,
            &[100; 3],
            &[20000; 3],
            0,
            0,
            0,
            10,
        );
        assert_eq!(st.lt_old_mode[2], d1);
    }
}
