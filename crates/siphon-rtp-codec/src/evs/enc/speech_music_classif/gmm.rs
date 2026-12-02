//! TS 26.442 `lib_enc/speech_music_classif_fx.c`: the speech / music classification based on the
//! GMM model (`sp_mus_classif_gmm_fx`).
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::cnst::{
    HANG_LEN, HIGHEST_FBIN, LOWEST_FBIN, M, M_LSP_SPMUS, NB, N_FEATURES, N_MIXTURES,
};
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::lsf_tools::sub_lsp2lsf;
use crate::evs::com::tools::{copy32, dot_product, dot_product_mat};
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    INVV_MUSIC_FX, INVV_NOISE_FX, INVV_SPEECH_FX, LVM_MUSIC_FX, LVM_NOISE_FX, LVM_SPEECH_FX,
    M_MUSIC_FX, M_NOISE_FX, M_SPEECH_FX, SF_8K_ADD_FX, SF_8K_MULT_FX, SF_ADD_FX, SF_MULT_FX,
    W_SPMUS_FX,
};
use crate::itu::basic_ops::{
    add, div_s, extract_h, extract_l, l_abs, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_shr,
    l_sub, mult_r, negate, norm_l, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::l_mult0;

/// `LOG_PROB_CONST`: 0.5 * N_FEATURES * LOG_PI2 in Q10
const LOG_PROB_CONST: i32 = 11292;
/// `N_FEATURES`
const FEATURES: usize = N_FEATURES as usize;
/// `ln(2)` in Q15
const LN2_Q15: i16 = 22713;

/// The features, scaling and probabilities a frame is classified from.
pub(super) struct GmmFeatures {
    /// `voi_fv`: scaled voicing feature
    pub voi_fv: i16,
    /// `cor_map_sum_fv`: scaled correlation map feature
    pub cor_map_sum_fv: i16,
    /// `LPCErr`: scaled LP prediction error feature
    pub lpc_err: i16,
    /// `high_lpn_flag`: noise log probability flag for NOISE_EST
    pub high_lpn_flag: i16,
}

/// The log of an energy `value` (`Q_esp`-scaled) in Q16: `ln(value) / 2^16`, 0 for 0.
fn ln_q16(value: i32, q_esp: i16) -> i32 {
    if value != 0 {
        let e_tmp = norm_l(value);
        let f_tmp = log2_norm_lc(l_shl(value, e_tmp));
        let e_tmp = sub(30, add(e_tmp, q_esp));
        mpy_32_16(e_tmp, f_tmp, LN2_Q15) // Q16
    } else {
        l_deposit_l(0)
    }
}

/// The feature vector of the frame (`FV`), updating the feature memories of `st`.
fn gmm_feature_vector(
    st: &mut EncoderState,
    pitch: &[i16],
    voicing: &[i16],
    lsp_new: &[i16],
    cor_map_sum: i16,
    eps_p: &[i32],
    ps: &[i32],
    non_sta: i16,
    q_esp: i16,
) -> [i16; FEATURES] {
    let mut fv = [0i16; FEATURES];
    let mut n = 0usize;
    let mut push = |value: i16| {
        fv[n] = value;
        n += 1;
    };

    let mut l_tmp = l_mult(pitch[0], 10923);
    l_tmp = l_mac(l_tmp, pitch[1], 10923);
    l_tmp = l_mac(l_tmp, pitch[2], 10923);
    if sub(st.tc_cnt, 1) == 0 || sub(st.tc_cnt, 2) == 0 {
        push(pitch[2]);
    } else {
        push(round_word(l_tmp));
    }

    if sub(st.tc_cnt, 1) == 0 || sub(st.tc_cnt, 2) == 0 {
        push(voicing[2]);
    } else {
        let mut l_tmp = l_mult(voicing[0], 10923);
        l_tmp = l_mac(l_tmp, voicing[1], 10923);
        l_tmp = l_mac(l_tmp, voicing[2], 10923);
        push(round_word(l_tmp));
    }

    let lsp: [i16; M as usize] = {
        let mut copy = [0i16; M as usize];
        copy.copy_from_slice(&lsp_new[..M as usize]);
        copy
    };
    let lsf2acos_fact: i16 = 25735;
    for i in 1..M_LSP_SPMUS as usize {
        let l_tmp = sub_lsp2lsf(lsp[i]);
        let tmp16 = round_word(l_shl(l_mult0(extract_l(l_tmp), lsf2acos_fact), 2));
        push(add(tmp16, st.last_lsp[i]));
        st.last_lsp[i] = tmp16;
    }

    push(round_word(l_mac(
        l_mult(cor_map_sum, 16384),
        st.last_cor_map_sum,
        16384,
    ))); // Q8 -> Q7
    st.last_cor_map_sum = cor_map_sum;

    push(round_word(l_mac(
        l_mult(non_sta, 16384),
        st.last_non_sta,
        16384,
    ))); // Q8 -> Q7
    st.last_non_sta = non_sta;

    if sub(st.bwidth, NB) == 0 {
        push(-1687);
    } else {
        let lepsp1 = ln_q16(eps_p[1], q_esp);
        let l_tmp = ln_q16(eps_p[13], q_esp);
        let l_tmp = l_sub(l_tmp, lepsp1); // Q16
        let ftmp = round_word(l_shl(l_tmp, 10)); // Q10
        push(add(ftmp, st.past_eps_p2));
        st.past_eps_p2 = ftmp;
    }

    // spectral features: the change and the stationarity of the normalised power spectrum
    let mut dps = [0i32; 128];
    let mut ps_norm = [0i32; 128];
    let (lo, hi) = (LOWEST_FBIN as usize, HIGHEST_FBIN as usize);

    let mut sum_ps = l_deposit_l(0);
    for &value in &ps[lo..hi] {
        sum_ps = l_add(sum_ps, value);
    }
    let mut exp1 = norm_l(sum_ps);
    let tmp1 = round_word(l_shl(sum_ps, exp1));
    exp1 = sub(30, exp1);

    for i in lo..hi {
        let mut exp2 = norm_l(ps[i]);
        let mut tmp2 = round_word(l_shl(ps[i], exp2));
        exp2 = sub(30, exp2);
        let scale = shr(sub(tmp1, tmp2), 15);
        tmp2 = shl(tmp2, scale);
        exp2 = sub(exp2, scale);
        let exp3 = sub(exp1, exp2);
        let tmp = div_s(tmp2, tmp1); // Q(15+exp3)
        ps_norm[i] = l_shl(i32::from(tmp), sub(10, exp3));
        dps[i] = l_abs(l_sub(ps_norm[i], st.past_ps[i - lo]));
    }

    let mut ps_diff = 0;
    for &value in &dps[lo..hi] {
        ps_diff = l_add(ps_diff, value); // Q25
    }

    let ps_diff_16: i16;
    if ps_diff != 0 {
        let mut e_tmp = norm_l(ps_diff);
        let f_tmp = log2_norm_lc(l_shl(ps_diff, e_tmp));
        e_tmp = sub(30 - 25, e_tmp);
        ps_diff = mpy_32_16(e_tmp, f_tmp, LN2_Q15); // Q16
        ps_diff_16 = round_word(l_shl(ps_diff, 10)); // Q10
    } else {
        ps_diff_16 = -11789;
    }
    push(add(ps_diff_16, st.past_ps_diff));
    st.past_ps_diff = ps_diff_16;

    let mut ps_sta = 0;
    for i in lo..hi {
        let mx = if l_sub(ps_norm[i], st.past_ps[i - lo]) > 0 {
            ps_norm[i]
        } else {
            st.past_ps[i - lo]
        };

        if dps[i] == 0 {
            ps_sta = l_add(ps_sta, l_shr(mx, 9)); // Q16
        } else {
            let mut exp1 = norm_l(l_add(dps[i], 336));
            let tmp1 = round_word(l_shl(l_add(dps[i], 336), exp1));
            exp1 = sub(30, exp1);
            let mut exp2 = norm_l(mx);
            let mut tmp2 = round_word(l_shl(mx, exp2));
            exp2 = sub(30, exp2);
            let scale = shr(sub(tmp1, tmp2), 15);
            tmp2 = shl(tmp2, scale);
            exp2 = sub(exp2, scale);
            let exp3 = sub(exp1, exp2);
            let tmp = div_s(tmp2, tmp1); // Q(15+exp3)
            let l_tmp = l_shl(i32::from(tmp), sub(1, exp3)); // Q16
            ps_sta = l_add(ps_sta, l_tmp); // Q16
        }
    }

    ps_sta = l_add(ps_sta, 336);
    let mut e_tmp = norm_l(ps_sta);
    let f_tmp = log2_norm_lc(l_shl(ps_sta, e_tmp));
    e_tmp = sub(30 - 16, e_tmp);
    let l_tmp = mpy_32_16(e_tmp, f_tmp, LN2_Q15); // Q16
    push(round_word(l_shl(l_tmp, 11))); // Q11

    copy32(&ps_norm[lo..], &mut st.past_ps, HIGHEST_FBIN - LOWEST_FBIN);

    fv
}

/// The log probability (Q9) of the feature vector `fv` under one of the three GMMs: the maximum over
/// the mixtures of `lvm[k] + (fv - m[k])' invV[k] (fv - m[k])`, without the constant.
fn gmm_max_log_probability(fv: &[i16; FEATURES], m: &[i16], inv_v: &[i32], lvm: &[i32]) -> i32 {
    let mut max = i32::MIN;
    for k in 0..N_MIXTURES as usize {
        let mut xm = [0i16; FEATURES];
        for p in 0..FEATURES {
            xm[p] = sub(fv[p], m[k * FEATURES + p]);
        }
        let l_tmp = dot_product_mat(&xm, &inv_v[k * FEATURES * FEATURES..], N_FEATURES); // Q10
        let py = l_add(lvm[k], l_tmp); // Q10
        max = max.max(py);
    }
    max
}

/// `sp_mus_classif_gmm_fx`: the first stage speech / music decision of the frame (1 music, 0 speech
/// or noise) from the GMM log probabilities of a 12 element feature vector (pitch, voicing, LSFs,
/// correlation map, non-stationarity, LP prediction error tilt, spectral change and stationarity),
/// then the hangover state machine and the weighted decision. Also gives the scaled voicing,
/// correlation map and LP error features the context based improvement uses.
pub(super) fn sp_mus_classif_gmm(
    st: &mut EncoderState,
    local_vad: i16,
    pitch: &[i16],
    voicing: &[i16],
    lsp_new: &[i16],
    cor_map_sum: i16,
    eps_p: &[i32],
    ps: &[i32],
    non_sta: i16,
    rel_e: i16,
    q_esp: i16,
) -> (i16, GmmFeatures) {
    let vad = local_vad;
    let ishift: [i16; 12] = [8, 0, 2, 2, 2, 2, 2, 1, 0, 2, 2, 1];

    // Preparation of the feature vector
    let mut fv = gmm_feature_vector(
        st,
        pitch,
        voicing,
        lsp_new,
        cor_map_sum,
        eps_p,
        ps,
        non_sta,
        q_esp,
    );

    // Scaling of the feature vector
    let (sf_m, sf_a): (&[i16], &[i32]) = if sub(st.bwidth, NB) == 0 {
        (&SF_8K_MULT_FX, &SF_8K_ADD_FX)
    } else {
        (&SF_MULT_FX, &SF_ADD_FX)
    };
    for i in 0..FEATURES {
        fv[i] = round_word(l_shl(l_mac(sf_a[i], fv[i], sf_m[i]), ishift[i]));
    }

    let voi_fv = fv[1];
    let cor_map_sum_fv = fv[7];
    let lpc_err = fv[9];

    // Calculation of posterior probability: log-probability
    let max_s = gmm_max_log_probability(&fv, &M_SPEECH_FX, &INVV_SPEECH_FX, &LVM_SPEECH_FX);
    let max_n = gmm_max_log_probability(&fv, &M_NOISE_FX, &INVV_NOISE_FX, &LVM_NOISE_FX);
    let max_m = gmm_max_log_probability(&fv, &M_MUSIC_FX, &INVV_MUSIC_FX, &LVM_MUSIC_FX);
    // The reference starts all three maxima at MIN_32 and so does gmm_max_log_probability

    let mut lps = extract_h(l_shl(l_sub(max_s, LOG_PROB_CONST), 16 - 1)); // Q9
    lps = lps.max(-10832);
    let lpm = extract_h(l_shl(l_sub(max_m, LOG_PROB_CONST), 16 - 1)); // Q9
    let lpm = lpm.max(-10832);

    // lpn = log(pyn) - 0.5 * N_FEATURES * log(2 * PI)
    let mut lpn = extract_h(l_shl(l_sub(max_n, LOG_PROB_CONST), 16 - 1)); // Q9
    lpn = lpn.max(-10832);

    let mut high_lpn_flag = 0;
    if sub(lpn, lps) > 0 && sub(lpn, lpm) > 0 {
        high_lpn_flag = 1;
    }

    if vad == 0 {
        lps = add(lpn, mult_r(6554, lpn)); // Q9
    }

    st.lpm = lpm;
    st.lps = lps;

    st.hq_generic_speech_class = 0;
    if sub(lps, add(lpm, 256)) > 0 {
        st.hq_generic_speech_class = 1;
    }

    // State machine (sp_mus_state < 0 .. inactive, > 0 .. entry, = 0 .. active)
    gmm_state_machine(st, vad, rel_e, lps, lpm);

    // Decision without hangover, weighted decision
    // the reference first sets dec = (lpm > lps) (0 when inactive); every branch of the final
    // decision below assigns it again, so the value is never read
    let mut dlp = sub(lpm, lps); // Q9
    if vad == 0 {
        dlp = 0;
    }

    let mut wrel_e = add(2048, mult_r(rel_e, 17476)); // 1/15 in Q18 -> 17476 result in Q11
    wrel_e = wrel_e.min(2048);
    wrel_e = wrel_e.max(20);

    if dlp < 0 && sub(dlp, st.past_dlp[0]) < 0 {
        if st.past_dlp[0] > 0 {
            st.wdrop = negate(dlp); // Q9
        } else {
            st.wdrop = add(st.wdrop, sub(st.past_dlp[0], dlp)); // Q9
        }
    } else {
        st.wdrop = 0;
    }

    let mut wdrop = mult_r(st.wdrop, 26214); // Q9*Q19->Q13
    wdrop = wdrop.min(8192); // limitation [0.1,1] Q13
    wdrop = wdrop.max(819);

    let mut wght = mult_r(wrel_e, wdrop); // Q11*Q13 -> Q9
    wght = wght.max(5);

    let l_tmp = l_mac(l_mult(wght, dlp), sub(512, wght), st.wdlp_0_95_sp);
    st.wdlp_0_95_sp = round_word(l_shl(l_tmp, 6));

    if sub(st.sp_mus_state, -HANG_LEN) == 0 {
        st.wdlp_0_95_sp = 0;
    }

    // Final speech/music decision
    let dec: i16;
    if vad == 0 && sub(st.sp_mus_state, -HANG_LEN) == 0 {
        dec = 0;
    } else if st.sp_mus_state <= 0 {
        dec = st.past_dec[0];
    } else if st.sp_mus_state > 0 && sub(st.sp_mus_state, HANG_LEN) < 0 {
        let weights = &W_SPMUS_FX[(st.sp_mus_state - 1) as usize];
        let mut l_tmp = l_mult(weights[0], dlp); // Q15*Q9
        l_tmp = l_add(
            l_tmp,
            dot_product(&weights[1..], &st.past_dlp, HANG_LEN - 1),
        );
        dec = i16::from(l_sub(l_tmp, 2 * (1 << 25)) > 0);
    } else if st.wdlp_0_95_sp > 0
        && st.past_dec[0] == 0
        && st.past_dec[1] == 0
        && st.past_dec[2] == 0
    {
        dec = 1;
    } else if st.past_dec[0] == 1 && st.wdlp_0_95_sp < 0 {
        dec = 0;
    } else {
        dec = st.past_dec[0];
    }

    // Updates
    st.past_dlp.copy_within(0..(HANG_LEN - 2) as usize, 1);
    st.past_dlp[0] = dlp;
    st.past_dec.copy_within(0..(HANG_LEN - 2) as usize, 1);
    st.past_dec[0] = dec;

    (
        dec,
        GmmFeatures {
            voi_fv,
            cor_map_sum_fv,
            lpc_err,
            high_lpn_flag,
        },
    )
}

/// The speech / music state machine of `sp_mus_classif_gmm_fx` (`sp_mus_state` < 0 inactive, > 0
/// entry, 0 active; `inact_cnt` the inactivity counter).
fn gmm_state_machine(st: &mut EncoderState, vad: i16, rel_e: i16, lps: i16, lpm: i16) {
    if vad != 0 {
        if sub(rel_e, -20 * 256) < 0 || (sub(lps, -5 * 512) <= 0 && sub(lpm, -5 * 512) <= 0) {
            if st.sp_mus_state > 0 {
                if sub(st.sp_mus_state, HANG_LEN) < 0 {
                    st.inact_cnt = 0;
                }
                st.sp_mus_state = 0;
            } else if sub(st.sp_mus_state, -HANG_LEN) > 0 {
                st.sp_mus_state = sub(st.sp_mus_state, 1);
            }
        } else if st.sp_mus_state <= 0 {
            if st.inact_cnt == 0 {
                st.sp_mus_state = 1;
            } else {
                st.sp_mus_state = HANG_LEN;
            }
            st.inact_cnt = 12;
        } else if st.sp_mus_state > 0 && sub(st.sp_mus_state, HANG_LEN) < 0 {
            st.sp_mus_state = add(st.sp_mus_state, 1);
        }

        if st.sp_mus_state < 0 && st.inact_cnt > 0 {
            st.inact_cnt = sub(st.inact_cnt, 1);
        }
    } else {
        if st.sp_mus_state > 0 && sub(st.sp_mus_state, HANG_LEN) < 0 {
            st.inact_cnt = 0;
        } else if st.inact_cnt > 0 {
            st.inact_cnt = sub(st.inact_cnt, 1);
        }

        if st.sp_mus_state > 0 && sub(st.sp_mus_state, HANG_LEN) < 0 {
            st.sp_mus_state = -HANG_LEN;
        } else if st.sp_mus_state > 0 {
            st.sp_mus_state = -1;
        } else if sub(st.sp_mus_state, -HANG_LEN) > 0 {
            st.sp_mus_state = sub(st.sp_mus_state, 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_machine_enters_on_activity_and_hangs_over_on_inactivity() {
        let mut st = Box::new(EncoderState::zeroed());
        // an active frame with a probable class enters the entry state with a fresh counter
        gmm_state_machine(&mut st, 1, 0, 0, 0);
        assert_eq!((st.sp_mus_state, st.inact_cnt), (1, 12));
        // inactivity in the entry state starts the hangover and clears the counter
        gmm_state_machine(&mut st, 0, 0, 0, 0);
        assert_eq!((st.sp_mus_state, st.inact_cnt), (-HANG_LEN, 0));
    }

    #[test]
    fn a_silent_frame_is_not_music() {
        let mut st = Box::new(EncoderState::zeroed());
        let eps_p = [1 << 20; 17];
        let ps = [1 << 16; 80];
        let (dec, _) = sp_mus_classif_gmm(
            &mut st, 0, &[100; 3], &[0; 3], &[0; 16], 0, &eps_p, &ps, 0, 0, 10,
        );
        assert_eq!(dec, 0);
        assert_eq!(st.past_dec[0], 0);
    }
}
