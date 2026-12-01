//! TS 26.442 `lib_enc/nois_est_fx.c`: background noise estimation (initialisation).

use crate::evs::basop::{madd_32_16, mult_32_16};
use crate::evs::cnst::{
    E_MIN_FX, LG10, MAX_FRAME_COUNTER, M_ALPHA_FX, M_GAMMA_FX, NB, NB_BANDS, NB_BANDS_SPMUS,
    ONE_MINUS_M_ALPHA, QSCALE, Q_SCALE, START_BAND_SPMUS, THR_NCHAR_NB_FX, THR_NCHAR_WB_FX,
};
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::tools::sum32;
use crate::evs::enc::multi_harm::multi_harm;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, l_abs, l_add, l_deposit_h, l_deposit_l, l_mac, l_msu, l_mult,
    l_shl, l_shr, l_shr_r, l_sub, mult_r, negate, norm_l, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::{l_comp, mpy_32_16};
use crate::itu::stl2009::{l_shl_r, mac_r};

/// `noise_est_init_fx`: initialise the noise estimator.
pub fn noise_est_init(
    total_noise: &mut i16,
    first_noise_updt: &mut i16,
    bckr: &mut [i32],
    enr_o: &mut [i32],
    ave_enr: &mut [i32],
    pit_o: &mut i16,
    a_en: &mut i16,
    st_harm_cor_cnt: &mut i16,
    bg_cnt: &mut i16,
    lt_tn_track: &mut i16,
    lt_tn_dist: &mut i16,
    lt_ellp_dist: &mut i16,
    lt_haco_ev: &mut i16,
    low_tn_track_cnt: &mut i16,
    etot_st_est: &mut i16,
    etot_sq_st_est: &mut i16,
) {
    for i in 0..NB_BANDS as usize {
        enr_o[i] = i32::from(E_MIN_FX);
        bckr[i] = i32::from(E_MIN_FX);
        ave_enr[i] = i32::from(E_MIN_FX);
    }
    *pit_o = 0;
    *total_noise = 0;
    *first_noise_updt = 0;
    *a_en = 6;
    *st_harm_cor_cnt = 0;
    *bg_cnt = 0;
    *lt_tn_track = 6554; // .20 in Q15
    *lt_tn_dist = 0;
    *lt_ellp_dist = 0;
    *lt_haco_ev = 13107; // .40 in Q15
    *low_tn_track_cnt = 0;
    *etot_st_est = 5120; // 20.0f in Q8
    *etot_sq_st_est = 1600; // 400 in Q2
}

// Local constants of `nois_est_fx.c`.
/// `ALPHA_FX` (.1 Q15).
const ALPHA_FX: i16 = 3277;
/// `ALPHAM1_FX` (.9 Q15).
const ALPHAM1_FX: i16 = 29491;
/// `TH_PC_FX`: max sum of pitch differences.
const TH_PC_FX: i16 = 12;
/// `COR_MIN16_FX` (.52 Q15).
const COR_MIN16_FX: i16 = 17039;
/// `COR_MAX16_FX` (.85 Q15).
const COR_MAX16_FX: i16 = 27853;
/// `TH_STA16_FX`: `350000 << 10` (10.0e5f causes problems with music, MODE1: 3.5e5f).
const TH_STA16_FX: i32 = 350_000 << 10;
/// `TH_EPS16_FX` (Q11, 1.6).
const TH_EPS16_FX: i16 = 3277;
/// `COR_MIN8_FX` (.65 Q15).
const COR_MIN8_FX: i16 = 21299;
/// `COR_MAX8_FX` (.70 Q15).
const COR_MAX8_FX: i16 = 22938;
/// `TH_EPS8_FX` (10.4 in Q11).
const TH_EPS8_FX: i16 = 21299;
/// `TH_STA8_FX`: `500000 << 10`.
const TH_STA8_FX: i32 = 500_000 << 10;
/// `HC_CNT_SLOW_FX`: limit for harm corr count slow.
const HC_CNT_SLOW_FX: i16 = 80;
/// `HE_LT_CNT_PRE_FX`.
const HE_LT_CNT_PRE_FX: i16 = 50;
/// `HE_LT_CNT_INIT_FX`.
const HE_LT_CNT_INIT_FX: i16 = 150;
/// `HE_LT_CNT_PRE_SHORT_FX`.
const HE_LT_CNT_PRE_SHORT_FX: i16 = 250;
/// `HE_LT_CNT_FX`.
const HE_LT_CNT_FX: i16 = 30;
/// `LN_E_MIN_PLUS_ONE_FX`: `max(1, ln(E_MIN + 1.0))` in Q8.
const LN_E_MIN_PLUS_ONE_FX: i16 = 1;
/// `COR_MAX_NNE_FX` (0.85 Q15).
const COR_MAX_NNE_FX: i16 = 27853;
/// `HE_LT_THR1_FX` (10.0 Q8).
const HE_LT_THR1_FX: i16 = 2560;
/// `HE_LT_THR2_FX` (30.0 Q8).
const HE_LT_THR2_FX: i16 = 7680;

/// `noise_est_AR1_Qx`: `y(n) = alpha * x + (1 - alpha) * y(n-1)`, with `x` and `y` in the same Qx
/// and `alpha` in Q15.
#[must_use]
pub fn noise_est_ar1_qx(x: i16, y: i16, alpha: i16) -> i16 {
    let alpham1 = sub(32767, alpha); // one cycle less than negate(add(-32768, alpha))
    mac_r(l_mult(y, alpham1), x, alpha)
}

/// `noise_est_ln_q8_fx`: `ln(L_enr + add1po * 1.0)` in Q8, for an energy in `q_new_plus_q_scale`.
pub fn noise_est_ln_q8(l_enr: i32, flag_add1p0: i16, q_new_plus_q_scale: i16) -> i16 {
    let mut l_tmp = l_add(l_enr, l_shl(1, q_new_plus_q_scale)); // +1.0f
    if flag_add1p0 == 0 {
        l_tmp = l_add(l_enr, 0); // +0, no offset
    }

    l_tmp = l_tmp.max(1); // make sure log2_norm_lc does not cause table reading out of bounds

    let mut e_ener = norm_l(l_tmp);
    let f_ener = log2_norm_lc(l_shl(l_tmp, e_ener));
    e_ener = sub(sub(30, e_ener), q_new_plus_q_scale);
    let l_tmp = mpy_32_16(e_ener, f_ener, 22713); // Q16 (22713 = Ln(2) in Q15)
    round_word(l_shl(l_tmp, 8)) // Q8
}

/// `eps_quota_fx`: `eps_num / eps_den` in `q_out` (0 to 15) from two prediction error energies
/// given as `(high, low)` pairs.
pub fn eps_quota(
    eps_num_h: i16,
    eps_num_l: i16,
    eps_den_h: i16,
    eps_den_l: i16,
    q_out: i16,
) -> i32 {
    let l_tmp_num = l_comp(eps_num_h, eps_num_l);
    let l_tmp_den = l_comp(eps_den_h, eps_den_l);

    let mut exp_num = sub(norm_l(l_tmp_num), 1); // make sure m_num is lower than m_den
    let mut m_num = extract_h(l_shl(l_tmp_num, exp_num));
    let exp_den = norm_l(l_tmp_den);
    let m_den = extract_h(l_shl(l_tmp_den, exp_den));

    exp_num = sub(exp_num, exp_den);
    if m_den != 0 {
        // The reference asserts m_den >= m_num here.
        m_num = div_s(m_num, m_den); // single basop
    }

    let num_shift = add(15 - q_out, exp_num);
    if m_den == 0 {
        // no division made due to zero denominator
        m_num = 0;
    }

    l_shr(i32::from(m_num), num_shift)
}

/// `noise_est_pre_fx`: track the frame energy and the signal dynamics (all energies Q8): the
/// tracks from below `etot_l` and above `etot_h`, the smoothed low energy `etot_l_lp`, the last
/// frame's energy, the energy variations `etot_v_h2`, the signal dynamics `sign_dyn_lp` and the
/// smoothed energy `etot_lp`.
pub fn noise_est_pre(
    etot: i16,
    ini_frame_fx: i16,
    etot_l: &mut i16,
    etot_h: &mut i16,
    etot_l_lp: &mut i16,
    etot_last: &mut i16,
    etot_v_h2: &mut i16,
    sign_dyn_lp: &mut i16,
    harm_cor_cnt: i16,
    etot_lp: &mut i16,
) {
    if sub(ini_frame_fx, 1) <= 0 {
        *etot_h = etot;
        *etot_l = etot;
        *etot_l_lp = etot;
        *etot_last = etot;
        *etot_v_h2 = 0;
        *etot_lp = etot;
        *sign_dyn_lp = 0;
    } else {
        // *Etot_lp = 0.20f*Etot + 0.80f* *Etot_lp;
        *etot_lp = mac_r(l_mult(6554, etot), 26214, *etot_lp);

        *etot_h = sub(*etot_h, 10); // 10=0.04 in Q8
        *etot_h = (*etot_h).max(etot);
        *etot_l = add(*etot_l, 20); // 20 = .08 in Q8

        // Could even be higher but it also delays first entry to DTX
        if sub(harm_cor_cnt, HE_LT_CNT_PRE_FX) > 0 {
            if sub(ini_frame_fx, HE_LT_CNT_INIT_FX.min(MAX_FRAME_COUNTER - 1)) < 0
                && sub(sub(*etot_h, *etot_lp), 3 * 256) < 0
            {
                // 3.0 Q8
                // *Etot_l += min(2,(*Etot_last-*Etot_l)*0.1f);
                let mut tmp = mult_r(sub(*etot_last, *etot_l), 3277); // factor in Q15 3277 .1*32768
                tmp = tmp.min(512); // 2.0 in Q8 is 512
                *etot_l = add(*etot_l, tmp); // Q8
            }

            // Avoids large steps in short active segments
            if sub(sub(*etot_last, *etot_l), HE_LT_THR2_FX) > 0
                && sub(harm_cor_cnt, HE_LT_CNT_PRE_SHORT_FX) > 0
            {
                // 30.0f*Q8
                // *Etot_l += (*Etot_last-*Etot_l)*0.02f;
                *etot_l = add(*etot_l, mult_r(sub(*etot_last, *etot_l), 655)); // 0.02 = 655 Q8
            } else if sub(sub(*etot_last, *etot_l), HE_LT_THR1_FX) > 0 {
                // 10.0 in Q8
                *etot_l = add(*etot_l, 20); // 0.08 is 20 in Q8
            }
        }

        *etot_l = (*etot_l).min(etot);

        if sub(ini_frame_fx, 100) < 0 && sub(*etot_l, *etot_l_lp) < 0 {
            // *Etot_l_lp = 0.1f * *Etot_l + (1.0f - 0.1) * *Etot_l_lp;
            *etot_l_lp = mac_r(l_mult(3277, *etot_l), 29491, *etot_l_lp);
        } else if (sub(harm_cor_cnt, HE_LT_CNT_FX) > 0
            && sub(sub(*etot_last, *etot_l), HE_LT_THR2_FX) > 0)
            || (sub(harm_cor_cnt, HE_LT_CNT_FX) > 0 && sub(ini_frame_fx, HE_LT_CNT_INIT_FX) < 0)
            || sub(sub(*etot_l_lp, *etot_l), HE_LT_THR2_FX) > 0
        {
            // *Etot_l_lp = 0.03f * *Etot_l + (1.0f - 0.03f) * *Etot_l_lp;
            *etot_l_lp = mac_r(l_mult(983, *etot_l), 31785, *etot_l_lp);
        } else {
            // *Etot_l_lp = 0.02f * *Etot_l + (1.0f - 0.02f) * *Etot_l_lp;
            *etot_l_lp = round_word(l_mac(l_mult(655, *etot_l), 32113, *etot_l_lp));
        }
        // *sign_dyn_lp = 0.1f * (*Etot_h - *Etot_l) + (1.0f - 0.1f) * *sign_dyn_lp;
        *sign_dyn_lp = round_word(l_mac(
            l_mult(3277, sub(*etot_h, *etot_l)),
            29491,
            *sign_dyn_lp,
        ));
    }
}

/// `noise_est_down_fx`: the downward noise update, the total noise estimate over the critical
/// bands `min_band..=max_band` (Q8 dB), the averaged band energies `enr` over both half-frames,
/// the temporary noise update `tmp_n` and the energy variations of noise frames.
///
/// `fr_bands` holds the two half-frames' band energies (Q_new + QSCALE), `etot` the frame energy,
/// `etot_last` the last frame's energy and `etot_v_h2` the energy variations (Q8). The reference
/// passes `Etot_last` by pointer but never writes it, so it is a value here.
pub fn noise_est_down(
    fr_bands: &[i32],
    bckr: &mut [i32],
    tmp_n: &mut [i32],
    enr: &mut [i32],
    min_band: i16,
    max_band: i16,
    total_noise: &mut i16,
    etot: i16,
    etot_last: i16,
    etot_v_h2: &mut i16,
    q_new: i16,
    e_min: i32,
) {
    let l_etot = l_shl(i32::from(etot), 16); // Q24 for later AR1 computations
    let l_etot_last = l_shl(i32::from(etot_last), 16);
    let mut l_etot_v_h2 = l_shl(i32::from(*etot_v_h2), 16);
    let scale = add(q_new, QSCALE);

    // Estimate total noise energy
    let mut total_noise_temp = 0;
    for i in min_band..=max_band {
        total_noise_temp = l_add(total_noise_temp, bckr[i as usize]); // Q_new+QSCALE
    }
    total_noise_temp = total_noise_temp.max(l_shl(e_min, 4));

    total_noise_temp = total_noise_temp.max(1); // make sure log2_norm_lc does not cause table reading out of bounds

    // totalNoise = 10.0f * (float)log10( *totalNoise );
    let mut e_noise = norm_l(total_noise_temp);
    let f_noise = log2_norm_lc(l_shl(total_noise_temp, e_noise));
    e_noise = sub(30, e_noise);
    e_noise = sub(e_noise, scale);
    let ltmp = mpy_32_16(e_noise, f_noise, LG10);
    *total_noise = round_word(l_shl(ltmp, 10)); // Q8

    // Average energy per frame for each frequency band
    for i in 0..NB_BANDS as usize {
        enr[i] = l_add(
            l_shr_r(fr_bands[i], 1),
            l_shr_r(fr_bands[NB_BANDS as usize + i], 1),
        ); // Q_new+QSCALE
    }

    // Background noise energy update
    for i in 0..NB_BANDS as usize {
        // tmpN[i] = (1-ALPHA) * bckr[i] + ALPHA * enr[i];
        let l_tmp = mult_32_16(enr[i], ALPHA_FX); // ALPHA * enr2
        tmp_n[i] = madd_32_16(l_tmp, bckr[i], ALPHAM1_FX); // Q_new+QSCALE
        tmp_n[i] = tmp_n[i].max(e_min); // handle div by zero in find_tilt_fx

        // if( tmpN[i] < bckr[i] ) { bckr[i] = tmpN[i]; }
        // Defend to increase noise estimate: keep as it is or decrease
        bckr[i] = bckr[i].min(tmp_n[i]).max(e_min); // Q_new+QSCALE
    }

    // Energy variation update
    // Etot_v = (float) fabs(*Etot_last - Etot);
    let mut l_etot_v = l_abs(l_sub(l_etot_last, l_etot)); // Q24

    // *Etot_v_h2 = (1.0f-0.02f) * *Etot_v_h2 + 0.02f * min(3.0f, Etot_v);
    l_etot_v_h2 = mult_32_16(l_etot_v_h2, 32113); // .98 in Q15, Q24+Q15+1 -16 => Q24
    l_etot_v = l_etot_v.min(3 * (1 << 24));
    let l_tmp = mult_32_16(l_etot_v, 655); // .02 in Q15, Q24+Q15+1 -16 ==> Q24

    *etot_v_h2 = round_word(l_add(l_etot_v_h2, l_tmp)); // Q24->Q8

    // if (*Etot_v_h2 < 0.1f) { *Etot_v_h2 = 0.1f; }
    *etot_v_h2 = (*etot_v_h2).max(26); // 0.1 in Q8
}

/// The thresholds of `noise_est_fx` that depend on the input bandwidth.
struct EpsThresholds {
    th_eps: i16,
    th_sta: i32,
    cor_min: i16,
    cor_max: i16,
}

/// What the per-band non-stationarity loop of `noise_est_fx` yields.
struct NonStationarity {
    non_sta: i32,
    lnon_sta2: i32,
    non_sta_b: i16,
}

/// `noise_est_fx`: the spectral energy ratio `ener_rat` of the low-frequency bins to the frame
/// energy (Q15).
fn noise_est_energy_ratio(st: &mut EncoderState, lf_e: &[i32], etot: i16, q_new: i16) {
    // st_fx->ener_RAT = 10.0f * (float)log10( mean(lf_E, 8));
    let mut ltmp = l_shr(lf_e[0], 3);
    for &value in &lf_e[1..8] {
        ltmp = l_add(ltmp, l_shr(value, 3));
    }
    ltmp = ltmp.max(1); // make sure log2_norm_lc does not cause table reading out of bounds
    let mut e_ener = norm_l(ltmp);
    let f_ener = log2_norm_lc(l_shl(ltmp, e_ener));
    e_ener = sub(30, e_ener);
    e_ener = sub(e_ener, sub(add(q_new, QSCALE), 2));
    let ltmp = mpy_32_16(e_ener, f_ener, LG10);
    let wtmp = round_word(l_shl(ltmp, 10)); // Q8

    // st_fx->ener_RAT /= (Etot + 0.01f);
    let wtmp1 = add(etot, 3); // 3 is 0.01 in Q8
    st.ener_rat = 0;
    if wtmp > 0 {
        st.ener_rat = 32767; // Q15
        if sub(wtmp1, wtmp) >= 0 {
            st.ener_rat = div_s(wtmp, wtmp1); // Q15, wtmp1 gte than wtmp
        }
    }
}

/// `noise_est_fx`: the spectral diversity of the critical bands 10 to `max_band` between the
/// current and the two previous frames. Returns `spec_div` (1 when the spectrum changed a lot);
/// `sp_div` / `q_sp_div` get the diversity measure and its Q.
fn noise_est_spectral_diversity(
    st: &EncoderState,
    fr_bands: &[i32],
    sp_div: &mut i16,
    q_sp_div: &mut i16,
) -> i16 {
    // weighted sum of spectral changes per critical bands
    let mut lsum_num = 0;
    let mut lsum_den = 0;

    // Find a proper scaling to prevent overflow, but acheiving good computation on low level signals
    let mut tmp_exp: i16 = 0;
    let mut exp_lmax = sub(30, norm_l(fr_bands[10]));
    let mut exp_lmax2 = sub(30, norm_l(st.fr_bands2[10]));
    tmp_exp = tmp_exp.max(sub(
        shl(exp_lmax.max(exp_lmax2), 1),
        exp_lmax.min(exp_lmax2),
    ));
    for i in 11..=st.max_band as usize {
        exp_lmax = sub(30, norm_l(fr_bands[i]));
        exp_lmax2 = sub(30, norm_l(st.fr_bands2[i]));
        tmp_exp = tmp_exp.max(sub(
            shl(exp_lmax.max(exp_lmax2), 1),
            exp_lmax.min(exp_lmax2),
        ));
    }
    tmp_exp = sub(tmp_exp, 30 - 4 - 4); // 4bits for internal summation and 4 bits for comparaison

    for i in 10..=st.max_band as usize {
        let (current, previous) = (fr_bands[i], st.fr_bands2[i]);
        let lnum = current.max(previous); // Don't need if anymore
        lsum_den = l_add(lsum_den, lnum);
        let mut ltmpden = current.min(previous);
        if ltmpden == 0 {
            ltmpden = l_add(ltmpden, 1);
        }
        let exp_num = sub(norm_l(lnum), 1);
        let mut num = extract_h(l_shl(lnum, exp_num));
        num = mult_r(num, num);
        let exp_den = norm_l(ltmpden);
        let den = extract_h(l_shl(ltmpden, exp_den));
        num = div_s(num, den);
        let ltmp = l_shr(
            i32::from(num),
            add(sub(sub(shl(exp_num, 1), exp_den), 15 + 1), tmp_exp),
        );
        lsum_num = l_add(lsum_num, ltmp);
    }
    lsum_den = l_shr(lsum_den, tmp_exp);

    // calculation of spectral diversity
    // THR_SPDIV_FX = 5 , 1/5 Q15 = 6554
    let mut spec_div = 0;
    if l_sub(mult_32_16(lsum_num, 6554), lsum_den) > 0 {
        // Qx+Q15+1-16 ==> Qx
        spec_div = 1;
    }

    // *sp_div = Lsum_num / (Lsum_den + 1e-5f);
    let exp_num = sub(norm_l(lsum_num), 1);
    let num = extract_h(l_shl(lsum_num, exp_num));

    lsum_den = l_add(lsum_den, 1);

    let exp_den = norm_l(lsum_den);
    let den = extract_h(l_shl(lsum_den, exp_den));

    *sp_div = div_s(num, den);
    *q_sp_div = add(15, sub(exp_num, exp_den));
    spec_div
}

/// `noise_est_fx`: detection of frames with high energy content in high frequencies, from the
/// ratio of the energy above the 10th critical band to the energy below it. Updates the long-term
/// `noise_char` and returns its binary decision.
fn noise_est_noise_character(
    st: &mut EncoderState,
    fr_bands: &[i32],
    q_new: i16,
    vad_bwidth: i16,
) -> i16 {
    // calculation of energy in first 10 critical bands
    let ltmp = sum32(&fr_bands[st.min_band as usize..], sub(10, st.min_band));

    // calculation of energy in the rest of bands
    let ltmp2 = sum32(&fr_bands[10..], sub(st.max_band, 9));

    let wtmp = shl(1, sub(add(q_new, QSCALE), 1));

    let mut noise_chartmp: i16;
    if l_msu(ltmp, 100, wtmp) < 0 || l_msu(ltmp2, 100, wtmp) < 0 {
        noise_chartmp = 0;
    } else {
        // ftemp2 /= ftemp
        let exp_num = sub(norm_l(ltmp2), 1);
        let mut num = extract_h(l_shl(ltmp2, exp_num));

        let exp_den = norm_l(ltmp);
        let den = extract_h(l_shl(ltmp, exp_den));
        num = div_s(num, den);
        noise_chartmp = extract_h(l_shr(i32::from(num), add(sub(exp_num, exp_den), 4 - 16)));
        // Q11
    }

    noise_chartmp = noise_chartmp.min(10 << 11); // Q11

    // update LT value of the final parameter
    // *st_noise_char = M_ALPHA * *st_noise_char + (1-M_ALPHA) * noise_chartmp
    st.noise_char = mac_r(
        l_mult(M_ALPHA_FX, st.noise_char),
        ONE_MINUS_M_ALPHA,
        noise_chartmp,
    );

    let mut nchar_thr = THR_NCHAR_WB_FX; // 1.0 Q11
    if sub(vad_bwidth, NB) == 0 {
        nchar_thr = THR_NCHAR_NB_FX; // 1.0 Q11
    }

    let mut noise_char = 0;
    if sub(st.noise_char, nchar_thr) > 0 {
        noise_char = 1;
    }
    noise_char
}

/// `noise_est_fx`: non-stationarity of every band against the long-term averages (`non_sta`
/// after the update of `ave_enr`, `non_sta2` after attacks, relative to the background for
/// `non_sta_b`), and the speech / music measure `non_sta_x`. Updates the averages and the past
/// log energies of the state.
fn noise_est_band_loop(
    st: &mut EncoderState,
    enr: &[i32],
    rel_e: i16,
    spec_div: i16,
    th_sta: i32,
    q_new: i16,
    le_min_scaled: i32,
    non_sta_x: &mut i16,
) -> NonStationarity {
    // set averaging factor
    // ftemp = relE; if( ftemp < 0.0f ) { ftemp = 0.0f; }
    let tmp = rel_e.max(0); // Q8

    // alpha = 0.064f * ftemp + 0.75f;
    let mut ltmp = mult_32_16(137_438_953, tmp); // Q31(.064)+Q8+1-16 --> Q24
    ltmp = l_mac(ltmp, 256, 24576); // Q8+Q15(.75)+1 --> Q24
    let mut alpha = round_word(l_shl(ltmp, 7)); // Q24 +7 --> Q31 Q15

    // if( alpha > 0.999f ) { alpha = 0.999f;}
    alpha = alpha.min(32735); // .999 in Q15
    let alpham1 = negate(add(-32768, alpha)); // 1.0 - alpha

    // during significant attacks, replace the LT energy by the current energy this will cause
    // non_sta2 failures to occur in different frames than non_sta failures
    let mut alpha2 = alpha;
    let mut alpha2m1 = alpham1;
    if spec_div > 0 {
        alpha2 = 0;
        alpha2m1 = 32767;
    }
    let mut lnon_sta2: i32 = 1 << 10;

    let mut non_sta: i32 = 1 << 10;
    *non_sta_x = 0;
    let mut non_sta_b: i16 = 0;

    for i in st.min_band as usize..=st.max_band as usize {
        // + 1.0f added to reduce sensitivity to non stationarity in low energies
        // tmp_enr = enr[i] + 1.0f;
        let tmp_q = add(q_new, Q_SCALE);
        let ltmp = l_shl(1, tmp_q); // 1.0 added in the right dynamic domain
        let l_tmp_enr = l_add(enr[i], ltmp); // enr scale dynamic
        let l_tmp_ave_enr = l_add(st.ave_enr[i], ltmp); // ave__enr scale dynamic

        if l_sub(non_sta, th_sta) <= 0 {
            // Just to limit the saturation
            // if( enr[i] > st_ave_enr2[i] )
            // non_sta2 = non_sta2 * ((enr[i]+1) / (st_ave_enr2[i]+1))
            let lnum = l_tmp_enr.max(l_tmp_ave_enr);

            // else
            // non_sta2 = non_sta2 * ((st_ave_enr2[i]+1) / (enr[i]+1))
            let lden = l_tmp_enr.min(l_tmp_ave_enr);

            let exp_num = sub(norm_l(lnum), 1);
            let mut num = extract_h(l_shl(lnum, exp_num));
            let exp_den = norm_l(lden);
            let den = extract_h(l_shl(lden, exp_den));
            num = div_s(num, den);
            let ltmp = mult_32_16(non_sta, num);
            non_sta = l_shr(ltmp, sub(exp_num, exp_den)); // Q10
        }

        // st->ave_enr[i] = alpha * st->ave_enr[i] + (1-alpha) * enr[i]; update long-term average
        let mut ltmp = mult_32_16(st.ave_enr[i], alpha);
        ltmp = l_add(ltmp, mult_32_16(enr[i], alpham1));
        st.ave_enr[i] = le_min_scaled.max(ltmp);

        // calculation of another non-stationarity measure (following attacks)
        // ave_enr2:: calculation of another non-stationarity measure (following attacks)
        let ltmp = l_shl(1, tmp_q); // 1.0 added in the right dynamic domain
        let l_tmp_ave_enr2 = l_add(st.ave_enr2[i], ltmp); // ave__enr scale dynamic

        if l_sub(lnon_sta2, th_sta) <= 0 {
            // Just to limit the saturation
            let lnum = l_tmp_enr.max(l_tmp_ave_enr2);
            let lden = l_tmp_enr.min(l_tmp_ave_enr2);

            let exp_num = sub(norm_l(lnum), 1);
            let mut num = extract_h(l_shl(lnum, exp_num));
            let exp_den = norm_l(lden);
            let den = extract_h(l_shl(lden, exp_den));
            num = div_s(num, den);
            let ltmp1 = mult_32_16(lnon_sta2, num);
            lnon_sta2 = l_shr(ltmp1, sub(exp_num, exp_den)); // Q10
        }

        // st_ave_enr2[i] = (float)alpha2 * st_ave_enr2[i] + (1.0f - alpha2) * (enr[i])
        let mut ltmp1 = mult_32_16(st.ave_enr2[i], alpha2);
        ltmp1 = l_add(ltmp1, mult_32_16(enr[i], alpha2m1));
        st.ave_enr2[i] = le_min_scaled.max(ltmp1);

        // calculation of non-stationarity measure for speech/music classification
        if sub(i as i16, START_BAND_SPMUS) >= 0
            && sub(i as i16, NB_BANDS_SPMUS + START_BAND_SPMUS) < 0
        {
            // log_enr = (float)ln_fx(enr[i]);
            let log_enr16 = noise_est_ln_q8(enr[i], 0, tmp_q);
            let past = i - START_BAND_SPMUS as usize;
            let wtmp = abs_s(sub(log_enr16, st.past_log_enr[past]));
            *non_sta_x = add(*non_sta_x, wtmp); // Q8
            st.past_log_enr[past] = log_enr16;

            // calculate non-stationarity feature relative background
            let tmp_enr = noise_est_ln_q8(enr[i], 1, tmp_q); // 1.0f added
            let mut tmp_floor = LN_E_MIN_PLUS_ONE_FX; // non dynamic init constant in Q8
            if sub(st.ini_frame, 100) >= 0 {
                tmp_floor = noise_est_ln_q8(st.bckr[i], 1, tmp_q);
            }
            non_sta_b = add(non_sta_b, abs_s(sub(tmp_enr, tmp_floor))); // Q8
        }
    } // end of band loop

    NonStationarity {
        non_sta,
        lnon_sta2,
        non_sta_b,
    }
}

/// What the linear prediction efficiency tracking of `noise_est_fx` yields.
struct PredictionEfficiency {
    eps_p_0_2: i16,
    eps_p_0_2_ad: i16,
    eps_p_0_2_ad_lp_max: i16,
    eps_p_2_16_dlp: i16,
    eps_p_2_16_dlp_max: i16,
}

/// `noise_est_fx`: the count of frames since the last correlation or harmonic event
/// (`harm_cor_cnt`) and the energy based pause length counter (`bg_cnt`).
fn noise_est_event_counters(
    st: &mut EncoderState,
    cor: &[i16],
    etot: i16,
    loc_harm: i16,
    st_e_var_est: i16,
) {
    let mut ltmp = l_mult(cor[0], 16384);
    ltmp = l_mac(ltmp, cor[1], 16384);

    st.harm_cor_cnt = add(st.harm_cor_cnt, 1);
    if etot > 0 && (loc_harm > 0 || sub(round_word(ltmp), COR_MAX_NNE_FX) > 0) {
        st.harm_cor_cnt = 0;
    }

    if sub(st.harm_cor_cnt, 1) > 0
        && (sub(etot, 3840) < 0 // 15 in Q8
            || (sub(st.ini_frame, 10) > 0 && sub(sub(etot, st.etot_lp), 1792) > 0))
    // 7 in Q8
    {
        st.harm_cor_cnt = 1;
    }

    if sub(st.harm_cor_cnt, 1) > 0
        && sub(etot, 7680) > 0 // 30.0f in Q8
        && sub(st_e_var_est, 32) > 0
    // 8.0f in Q2
    {
        // st->harm_cor_cnt = max(1, (short) round_f( (float) st->harm_cor_cnt / 4.0f )) ;
        st.harm_cor_cnt = 1.max(shr(add(st.harm_cor_cnt, 2), 1));
    }

    // Energy based pause length counter
    if st.bg_cnt >= 0 && sub(sub(etot, st.etot_l_lp), 1280) > 0 {
        // 5.0 in Q8
        // Possible speech burst
        st.bg_cnt = -1;
    } else if sub(st.bg_cnt, -1) == 0 && sub(sub(etot, st.etot_l_lp), 1280) < 0 {
        // 5 in Q8
        // Possible start of speech pause
        st.bg_cnt = 0;
    }
    if st.bg_cnt >= 0 {
        st.bg_cnt = add(st.bg_cnt, 1);
    }
}

/// `noise_est_fx`: linear prediction efficiency of the orders 0 to 2 and 2 to 16, and their
/// long-term tracks (all Q12). Updates the tracks in the state.
fn noise_est_prediction_efficiency(
    st: &mut EncoderState,
    eps_p_h: &[i16],
    eps_p_l: &[i16],
) -> PredictionEfficiency {
    // epsP_0_2 = max(0 , min(8, epsP[0] / epsP[2]));
    let ltmp = eps_quota(eps_p_h[0], eps_p_l[0], eps_p_h[2], eps_p_l[2], 12); // Word32 Q12
                                                                              // may saturate: NB saturation in Q12 sets max value to 7,999
    let mut eps_p_0_2 = round_word(l_shl(ltmp, 16)); // Q12+16 -16 -> Q12

    eps_p_0_2 = eps_p_0_2.max(0); // min value is 0, Q12

    // st->epsP_0_2_lp = 0.15f * epsP_0_2 + (1.0f-0.15f) * st->epsP_0_2_lp;
    let mut alpha: i16 = 4915; // 0.15 in Q15
    st.eps_p_0_2_lp = noise_est_ar1_qx(eps_p_0_2, st.eps_p_0_2_lp, alpha);

    // epsP_0_2_ad = (float) fabs(epsP_0_2 - st->epsP_0_2_lp );
    let eps_p_0_2_ad = abs_s(sub(eps_p_0_2, st.eps_p_0_2_lp)); // Q12

    // if (epsP_0_2_ad < st->epsP_0_2_ad_lp) { 0.1f ... } else { 0.2f ... }
    alpha = 6554; // 0.2 Q15
    if sub(eps_p_0_2_ad, st.eps_p_0_2_ad_lp) < 0 {
        alpha = shr(alpha, 1); // 0.1 Q15
    }
    st.eps_p_0_2_ad_lp = noise_est_ar1_qx(eps_p_0_2_ad, st.eps_p_0_2_ad_lp, alpha);

    // epsP_0_2_ad_lp_max = max(epsP_0_2_ad,st->epsP_0_2_ad_lp);
    let eps_p_0_2_ad_lp_max = eps_p_0_2_ad.max(st.eps_p_0_2_ad_lp); // Q12

    // Linear predition efficiency 2 to 16 order
    // epsP_2_16 = max(0 , min(8, epsP[2] / epsP[16]));
    let ltmp = eps_quota(eps_p_h[2], eps_p_l[2], eps_p_h[16], eps_p_l[16], 12); // Word32 Q12
                                                                                // may saturate: NB saturation in Q12 sets max value to 7,999
    let mut eps_p_2_16 = round_word(l_shl(ltmp, 16)); // Q12+16 -16 -> Q12

    eps_p_2_16 = eps_p_2_16.max(0); // min value is 0, Q12

    // if (epsP_2_16 > st->epsP_2_16_lp) { 0.2f } else { 0.03f }; epsP_2_16_lp2 = 0.02f
    alpha = 983; // 0.03 Q15
    if sub(eps_p_2_16, st.eps_p_2_16_lp) > 0 {
        alpha = 6554; // 0.2 Q15
    }
    st.eps_p_2_16_lp = noise_est_ar1_qx(eps_p_2_16, st.eps_p_2_16_lp, alpha);

    st.eps_p_2_16_lp2 = noise_est_ar1_qx(eps_p_2_16, st.eps_p_2_16_lp2, 655); // 0.02

    let eps_p_2_16_dlp = sub(st.eps_p_2_16_lp, st.eps_p_2_16_lp2);

    // if (epsP_2_16_dlp < st->epsP_2_16_dlp_lp2 ) { 0.02f } else { 0.05f }
    alpha = 1638; // 0.05 Q15
    if sub(eps_p_2_16_dlp, st.eps_p_2_16_dlp_lp2) < 0 {
        alpha = 655; // 0.02 Q15
    }
    st.eps_p_2_16_dlp_lp2 = noise_est_ar1_qx(eps_p_2_16_dlp, st.eps_p_2_16_dlp_lp2, alpha);

    // epsP_2_16_dlp_max = max(epsP_2_16_dlp,st->epsP_2_16_dlp_lp2);
    let eps_p_2_16_dlp_max = eps_p_2_16_dlp.max(st.eps_p_2_16_dlp_lp2);

    PredictionEfficiency {
        eps_p_0_2,
        eps_p_0_2_ad,
        eps_p_0_2_ad_lp_max,
        eps_p_2_16_dlp,
        eps_p_2_16_dlp_max,
    }
}

/// `noise_est_fx`: the long-term extensions of the frame features (`lt_tn_track`, `lt_tn_dist`,
/// `lt_Ellp_dist`, `lt_haco_ev`, `low_tn_track_cnt`) and the long-term non-stationarity measure
/// `act_pred`.
fn noise_est_long_term(st: &mut EncoderState, etot: i16, non_sta: i32, th_sta: i32, loc_harm: i16) {
    let mut tmp = sub(etot, st.total_noise); // Q8
                                             // st->lt_tn_track = 0.03f* (Etot - st->totalNoise < 10) + 0.97f*st->lt_tn_track;
    let mut tmp2: i16 = 0;
    if sub(tmp, 2560) < 0 {
        // 10 in Q8
        tmp2 = 32767;
    }
    st.lt_tn_track = noise_est_ar1_qx(tmp2, st.lt_tn_track, 983); // 0.03 in Q15, Q15 state

    // st->lt_tn_dist = 0.03f* (Etot - st->totalNoise) + 0.97f*st->lt_tn_dist;
    st.lt_tn_dist = noise_est_ar1_qx(tmp, st.lt_tn_dist, 983); // 0.03 in Q15, Q8 state

    // st->lt_Ellp_dist = 0.03f* (Etot - st->Etot_l_lp) + 0.97f*st->lt_Ellp_dist;
    tmp = sub(etot, st.etot_l_lp); // Q8
    st.lt_ellp_dist = noise_est_ar1_qx(tmp, st.lt_ellp_dist, 983); // 0.03 in Q15, Q8 state

    // if (st->harm_cor_cnt == 0) { st->lt_haco_ev = 0.03f*1.0 + 0.97f*st->lt_haco_ev; }
    // else { st->lt_haco_ev = 0.99f*st->lt_haco_ev; }
    if st.harm_cor_cnt == 0 {
        st.lt_haco_ev = noise_est_ar1_qx(32767, st.lt_haco_ev, 983); // .03 in Q15, Q15 state
    } else {
        st.lt_haco_ev = mult_r(32440, st.lt_haco_ev); // .99 in Q15, Q15 state
    }

    // if (st->lt_tn_track < 0.05f) { st->low_tn_track_cnt++; } else { st->low_tn_track_cnt=0; }
    tmp = 0;
    if sub(st.lt_tn_track, 1638) < 0 {
        // 0.05 in Q15
        tmp = add(st.low_tn_track_cnt, 1);
    }
    st.low_tn_track_cnt = tmp;

    // update of the long-term non-stationarity measure (between 0 and 1)
    // if ( (non_sta > th_sta) || (*loc_harm > 0) ) {
    //     st->act_pred = M_GAMMA * st->act_pred + (1-M_GAMMA) * 1;
    // } else { st->act_pred = M_GAMMA * st->act_pred + (1-M_GAMMA) * 0; }
    let ltmp = l_mult(M_GAMMA_FX, st.act_pred); // Q15*Q15+1 --> Q31, 32440= .99 Q15
    tmp = round_word(ltmp); // Q15
    if l_sub(non_sta, th_sta) > 0 || loc_harm > 0 {
        // float th_sta NB 5e10, WB 3.5e10
        tmp = mac_r(ltmp, -32768 + M_GAMMA_FX, -32768); // (-0.01)*(-1.0)
    }
    st.act_pred = tmp;
}

/// `noise_est_fx`: whether the signal is active (`vad_2nd_stage`), as the second stage of the
/// background noise adaptation; adjusts the noise adaptation hangover counter `a_en`.
fn noise_est_activity(
    st: &mut EncoderState,
    cor: &[i16],
    eps_p_h: &[i16],
    eps_p_l: &[i16],
    etot: i16,
    tmp_pc: i16,
    noise_char: i16,
    loc_harm: i16,
    non_sta: i32,
    lnon_sta2: i32,
    limits: &EpsThresholds,
) {
    // note this epsP2/eps16 is not limited to 8 as, epsP_2_16, is !!
    let leps_p = eps_quota(eps_p_h[2], eps_p_l[2], eps_p_h[16], eps_p_l[16], 11); // L_epsP in Q11

    let mut vad_2nd_stage = 0; // background noise present - decrement counter

    let ltmp = l_mult(cor[0], 16384); // Q15 + Q15(.5)) + 1 -> Q31
    let mut cor_tmp = mac_r(ltmp, cor[1], 16384); // Q31 -16 -> Q15
    if etot < 0 {
        cor_tmp = 0;
    }

    if (sub(st.harm_cor_cnt, 3 * HC_CNT_SLOW_FX) < 0
        && (l_sub(non_sta, limits.th_sta) > 0
            || sub(tmp_pc, TH_PC_FX) < 0
            || noise_char > 0))
        || (sub(st.ini_frame, HE_LT_CNT_INIT_FX) > 0 && sub(sub(etot, st.etot_l_lp), 2560) > 0)
        || sub(cor_tmp, limits.cor_max) > 0 // Q15
        || l_sub(leps_p, i32::from(limits.th_eps)) > 0 // Q11
        || loc_harm > 0
        || (sub(st.act_pred, 26214) > 0 && l_sub(lnon_sta2, limits.th_sta) > 0)
    // act_pred in Q15, th_sta in Q10
    {
        vad_2nd_stage = 1; // active signal present - increment counter
    }

    let mut tmp: i16 = 2; // Signal present
    if vad_2nd_stage == 0 {
        tmp = -1; // Background present
    }
    st.a_en = add(st.a_en, tmp);

    st.a_en = st.a_en.min(6);
    st.a_en = st.a_en.max(0);
}

/// The background noise detectors of `noise_est_fx` that decide the noise update.
struct BackgroundDetectors {
    ae_bgd: i16,
    sd1_bgd: i16,
    tn_ini: i16,
    bg_bgd2: i16,
    new_pos_bg: i16,
    pau: i16,
}

/// `noise_est_fx`: the additional noise-only detectors (NNE): comparisons of the frame energy,
/// the prediction efficiencies and the long-term correlation / harmonic features with their
/// thresholds, combined into the flags that select the noise update (`new_pos_bg`, `pau`,
/// `tn_ini`, ...).
fn noise_est_detectors(
    st: &EncoderState,
    etot: i16,
    non_sta: i32,
    non_sta_b: i16,
    prediction: &PredictionEfficiency,
) -> BackgroundDetectors {
    let eps_p_0_2 = prediction.eps_p_0_2;
    let eps_p_0_2_ad = prediction.eps_p_0_2_ad;
    let eps_p_0_2_ad_lp_max = prediction.eps_p_0_2_ad_lp_max;
    let eps_p_2_16_dlp = prediction.eps_p_2_16_dlp;
    let eps_p_2_16_dlp_max = prediction.eps_p_2_16_dlp_max;
    let etot_v_h2 = st.etot_v_h2;
    let etot_l_lp = st.etot_l_lp;
    let st_harm_cor_cnt = st.harm_cor_cnt;

    // Additional NNE detectors

    // comb_ahc_epsP = max(max(st->act_pred, st->lt_haco_ev), epsP_2_16_dlp);
    //                             Q15            Q15          Q12
    let comb_ahc_eps_p = shr(st.act_pred, 15 - 12)
        .max(shr(st.lt_haco_ev, 15 - 12))
        .max(eps_p_2_16_dlp); // Q12

    // comb_hcm_epsP = max(max(st->lt_haco_ev,epsP_2_16_dlp_max),epsP_0_2_ad_lp_max);
    //                            Q15         Q12                 Q12
    let comb_hcm_eps_p = shr(st.lt_haco_ev, 15 - 12)
        .max(eps_p_2_16_dlp_max)
        .max(eps_p_0_2_ad_lp_max); // Q12

    // haco_ev_max = max(*st_harm_cor_cnt==0,st->lt_haco_ev);
    let mut tmp: i16 = 0;
    if st_harm_cor_cnt == 0 {
        tmp = 32767;
    }
    let haco_ev_max = tmp.max(st.lt_haco_ev); // Q15

    // Etot_l_lp_thr = st->Etot_l_lp + (1.5f + 1.5f * (st->Etot_lp<50.0f))*st->Etot_v_h2;
    let mut tmp: i16 = 12288; // 1.5 Q13
    if sub(st.etot_lp, 12800) < 0 {
        // 50.0 in Q8
        tmp = shl(tmp, 1); // 1.5 + 1.5 Q13
    }
    let ltmp = l_deposit_h(st.etot_l_lp);
    let etot_l_lp_thr = round_word(l_add(ltmp, l_shl(l_mult(tmp, etot_v_h2), 2))); // Q13+Q8+1 +2 = Q24 -> Q8

    // enr_bgd = Etot < Etot_l_lp_thr;
    let mut enr_bgd: i16 = 0;
    if sub(etot, etot_l_lp_thr) < 0 {
        // Q8
        enr_bgd = 1; // Q0
    }

    // cns_bgd = (epsP_0_2 > 7.95f) && (non_sta< 1e3f);
    let mut cns_bgd: i16 = 0;
    if sub(eps_p_0_2, 32563) > 0 // 7.95 in Q12
        && l_sub(non_sta, 1_024_000) < 0
    // 1e3f in Q10 ?
    {
        cns_bgd = 1; // Q0
    }

    // lp_bgd = epsP_2_16_dlp_max < 0.10f;
    let mut lp_bgd: i16 = 0;
    if sub(eps_p_2_16_dlp_max, 410) < 0 {
        // 0.10 Q12
        lp_bgd = 1; // Q0
    }

    // ns_mask = non_sta < 1e5f;
    let mut ns_mask: i16 = 0;
    if l_sub(non_sta, 102_400_000) < 0 {
        // (1e5f in Q10)
        ns_mask = 1; // Q0
    }

    // lt_haco_mask = st->lt_haco_ev < 0.5f;
    let mut lt_haco_mask: i16 = 0;
    if sub(st.lt_haco_ev, 16384) < 0 {
        // (.5 in Q15)
        lt_haco_mask = 1; // Q0
    }

    // bg_haco_mask = haco_ev_max < 0.4f;
    let mut bg_haco_mask: i16 = 0;
    if sub(haco_ev_max, 13107) < 0 {
        // (0.4 in Q15)
        bg_haco_mask = 1; // Q0
    }

    // SD_1 = ( (epsP_0_2_ad > 0.5f) && (epsP_0_2 > 7.95f) );
    let mut sd_1: i16 = 0;
    if sub(eps_p_0_2_ad, 2048) > 0 // 0.5 in Q12
        && sub(eps_p_0_2, 32563) > 0
    // 7.95 in Q12
    {
        sd_1 = 1; // Q0
    }
    let sd_1_inv = sub(1, sd_1); // Q0

    // NB "STL::test()" has a cost of 2, using bitwise "s_and", "s_or" at a cost of 1
    // NB only lowest bit position is used, result is always 0 or 1

    // bg_bgd3 = enr_bgd || ( ( cns_bgd || lp_bgd ) && ns_mask && lt_haco_mask && SD_1==0 );
    let tmp = (((cns_bgd | lp_bgd) & ns_mask) & lt_haco_mask) & sd_1_inv;
    let bg_bgd3 = enr_bgd | tmp;

    // PD_1 = (epsP_2_16_dlp_max < 0.10f ) ;
    let pd_1: i16 = i16::from(sub(eps_p_2_16_dlp_max, 410) < 0); // 0.10 in Q12
                                                                 // PD_2 = (epsP_0_2_ad_lp_max < 0.10f ) ;
    let pd_2: i16 = i16::from(sub(eps_p_0_2_ad_lp_max, 410) < 0); // 0.10 in Q12
                                                                  // PD_3 = (comb_ahc_epsP < 0.85f );
    let pd_3: i16 = i16::from(sub(comb_ahc_eps_p, 3482) < 0); // 0.85 in Q12
                                                              // PD_4 = comb_ahc_epsP < 0.15f;
    let pd_4: i16 = i16::from(sub(comb_ahc_eps_p, 614) < 0); // 0.15 in Q12
                                                             // PD_5 = comb_hcm_epsP < 0.30f;
    let pd_5: i16 = i16::from(sub(comb_hcm_eps_p, 1229) < 0); // 0.30 in Q12

    // BG_1 = ( (SD_1==0) || (Etot < Etot_l_lp_thr) )
    //            && bg_haco_mask && (st->act_pred < 0.85f) && (st->Etot_lp < 50.0f);
    let mut bg_1: i16 = 0;
    if (sd_1 == 0 || sub(etot, etot_l_lp_thr) < 0)
        && bg_haco_mask != 0
        && sub(st.act_pred, 27853) < 0 // 0.85f in Q15
        && sub(st.etot_lp, 50 * 256) < 0
    // 50.0 in Q8
    {
        bg_1 = 1;
    }

    // PAU = (st->aEn==0)
    //   || ( (Etot < 55.0f) && (SD_1==0) && ( ( PD_3 && (PD_1 || PD_2 ) ) || ( PD_4 || PD_5 ) ) );
    let mut pau: i16 = 0; // Q0
    if st.a_en == 0 {
        pau = 1; // Q0
    }
    let mut tmp: i16 = 0; // Q0
    if sub(etot, 55 * 256) < 0 {
        // 55.0 in Q8
        tmp = 1; // Q0
    }
    tmp &= sd_1_inv;
    pau |= tmp & ((pd_3 & (pd_1 | pd_2)) | (pd_4 | pd_5));

    // NEW_POS_BG = (PAU | BG_1) & bg_bgd3; note bitwise logic in float
    let new_pos_bg = (pau | bg_1) & bg_bgd3;

    // Original silence detector works in most cases
    // aE_bgd = (st->aEn == 0);
    let mut ae_bgd: i16 = 0;
    if st.a_en == 0 {
        ae_bgd = 1;
    }

    // When the signal dynamics is high and the energy is close to the background estimate
    // sd1_bgd = (st->sign_dyn_lp > 15) && (Etot - st->Etot_l_lp ) < 2*st->Etot_v_h2
    //               && st->harm_cor_cnt > 20;
    let mut sd1_bgd: i16 = 0;
    if sub(st.sign_dyn_lp, 15 * 256) > 0 // 15 in Q8
        && sub(sub(etot, st.etot_l_lp), shl(etot_v_h2, 1)) < 0 // Q8, Etot_v_h2 has limited dynmics can be upscaled
        && sub(st_harm_cor_cnt, 20) > 0
    {
        sd1_bgd = 1;
    }

    // tn_ini = st->ini_frame < 150 && st->harm_cor_cnt > 5 &&
    //            ( (st->act_pred < 0.59f && st->lt_haco_ev <0.23f ) || st->act_pred < 0.38f ||
    //              st->lt_haco_ev < 0.15f || non_staB < 50.0f || aE_bgd );
    let mut tmp: i16 = 0;
    if (sub(st.act_pred, 19333) < 0 && sub(st.lt_haco_ev, 7537) < 0) // .59 in Q15 .23 in Q15
        || sub(st.act_pred, 12452) < 0 // .38 in Q15
        || sub(st.lt_haco_ev, 4915) < 0 // .15 in Q15
        || sub(non_sta_b, 50 * 256) < 0 // 50.0 in Q8
        || ae_bgd != 0
        || (sub(etot, 10752) < 0 // 42 in Q8
            && sub(st.harm_cor_cnt, 10) > 0
            && sub(st.lt_haco_ev, 11469) < 0 // 0.35 in Q15
            && sub(st.act_pred, 26214) < 0)
    // 0.80 in Q15
    {
        tmp = 1;
    }

    let mut tn_ini: i16 = 0;
    if sub(st.ini_frame, HE_LT_CNT_INIT_FX) < 0
        && sub(st.harm_cor_cnt, 5) > 0 // > 5 Q0
        && sub(sub(etot, st.etot_lp), 1792) < 0 // 7 in Q8
        && tmp != 0
    {
        tn_ini = 1;
    }

    // Energy close to the background estimate serves as a mask for other background detectors
    // bg_bgd2 = Etot < Etot_l_lp_thr || tn_ini ;
    let mut bg_bgd2: i16 = 0;
    if sub(etot, etot_l_lp_thr) < 0 || tn_ini != 0 {
        bg_bgd2 = 1; // Q0
    }
    let _ = etot_l_lp;

    BackgroundDetectors {
        ae_bgd,
        sd1_bgd,
        tn_ini,
        bg_bgd2,
        new_pos_bg,
        pau,
    }
}

/// `noise_est_fx`: the background noise estimate update. Moves `bckr` towards the temporary
/// update `tmp_n` with a step that depends on how sure the detectors are about a noise-only frame,
/// or, if the frame is not noise-only, lowers it in long music and tracks the zero rate of `a_en`.
fn noise_est_update_background(
    st: &mut EncoderState,
    tmp_n: &[i32],
    etot: i16,
    non_sta_b: i16,
    detectors: &BackgroundDetectors,
    le_min_scaled: i32,
) {
    let etot_l_lp = st.etot_l_lp;
    let BackgroundDetectors {
        ae_bgd,
        sd1_bgd,
        tn_ini,
        bg_bgd2,
        new_pos_bg,
        pau,
    } = *detectors;

    let mut tmp: i16 = 0;
    // if (( bg_bgd2 && ( aE_bgd || sd1_bgd || st->lt_tn_track >0.90f || NEW_POS_BG ) ) || tn_ini )
    if sub(st.lt_tn_track, 29491) > 0 {
        // .90 in Q15
        tmp = 1;
    }

    if ((bg_bgd2 & (ae_bgd | (sd1_bgd | (tmp | new_pos_bg)))) | tn_ini) != 0 {
        if (sub(st.act_pred, 27853) < 0 // 0.85 in Q15
            && ae_bgd != 0
            && (sub(st.lt_ellp_dist, 10 * 256) < 0 || sd1_bgd != 0) // 10.0 in Q8
            && sub(st.lt_tn_dist, 40 * 256) < 0 // 40.0 in Q8
            && sub(sub(etot, st.total_noise), 10 * 256) < 0)
            // 10.0 in Q8
            || (st.first_noise_updt == 0
                && sub(st.harm_cor_cnt, 80) > 0
                && ae_bgd != 0
                && sub(st.lt_a_en_zero, 16384) > 0)
            // .5 in Q15
            || (tn_ini != 0
                && (ae_bgd != 0 || sub(non_sta_b, 10 * 256) < 0 || sub(st.harm_cor_cnt, 80) > 0))
        // 10.0 in Q8
        {
            st.first_noise_updt = 1;
            st.bckr[..NB_BANDS as usize].copy_from_slice(&tmp_n[..NB_BANDS as usize]);
        } else if (sub(st.act_pred, 26214) < 0 // .8 in Q15
            && (ae_bgd != 0 || pau != 0)
            && sub(st.lt_haco_ev, 3277) < 0)
            // .10 in q15
            || (sub(st.act_pred, 22938) < 0 // 0.70 in Q15
                && (ae_bgd != 0 || sub(non_sta_b, 17 * 256) < 0) // 17.0 in Q8
                && pau != 0
                && sub(st.lt_haco_ev, 4915) < 0)
            // 0.15 in Q15
            || (sub(st.harm_cor_cnt, 80) > 0
                && sub(st.total_noise, 5 * 256) > 0 // 5.0 in Q8
                && sub(
                    etot,
                    256.max(add(
                        etot_l_lp,
                        add(st.etot_v_h2, shr(st.etot_v_h2, 1)),
                    )),
                ) < 0)
            // 1.5= 1.0+.5
            || (sub(st.harm_cor_cnt, 50) > 0
                && sub(st.first_noise_updt, 30) > 0
                && ae_bgd != 0
                && sub(st.lt_a_en_zero, 16384) > 0)
            // .5 in Q15
            || tn_ini != 0
        {
            let mut updt_step: i16 = 3277; // 0.1 in Q15
                                           // if ( !aE_bgd && st->harm_cor_cnt < 50 && ( (st->act_pred > 0.6f)
                                           //     || ( (tn_ini==0) && (Etot_l_lp - st->totalNoise < 10.0f) && non_staB > 8.0f ) ) )
            if ae_bgd == 0
                && sub(st.harm_cor_cnt, 50) < 0
                && (sub(st.act_pred, 19661) > 0 // 0.6 in Q15
                    || (tn_ini == 0
                        && sub(sub(etot_l_lp, st.total_noise), 10 * 256) < 0 // 10.0 in Q8
                        && sub(non_sta_b, 8 * 256) > 0))
            // 8.0 in Q8
            {
                updt_step = 328; // 0.01 Q15
            }
            st.first_noise_updt = 1;
            for i in 0..NB_BANDS as usize {
                // st->bckr[i] = st->bckr[i] + updt_step * (tmpN[i]-st->bckr[i]);
                // 32 bit state update
                let mut ltmp = l_sub(tmp_n[i], st.bckr[i]); // Q_new+Q_SCALE
                ltmp = mult_32_16(ltmp, updt_step); // Q_new+Q_SCALE+15+1 -16
                st.bckr[i] = l_add(ltmp, st.bckr[i]);
            }
        } else if ae_bgd != 0 || sub(st.harm_cor_cnt, 100) > 0 {
            // else if (aE_bgd || st->harm_cor_cnt > 100 )
            st.first_noise_updt = add(st.first_noise_updt, 1);
        }
    } else {
        // If in music lower bckr to drop further
        if sub(st.low_tn_track_cnt, 300) > 0
            && sub(st.lt_haco_ev, 29491) > 0 // .9 in Q15
            && st.total_noise > 0
        {
            for bckr in &mut st.bckr[..NB_BANDS as usize] {
                if l_sub(*bckr, l_shl(le_min_scaled, 1)) > 0 {
                    // 2*E_MIN(float) in float, here we use 2*Le_min_scaled Q_new+Q_SCALE
                    // st->bckr[i] = 0.98f*st->bckr[i];
                    *bckr = mult_32_16(*bckr, 32113); // .98 in Q15
                }
            }
        }
        // st->lt_aEn_zero = 0.2f * (st->aEn==0) + (1-0.2f) *st->lt_aEn_zero;
        // y(n+1) = alpha*tmp + (1-alpha)*y(n)
        let mut tmp: i16 = 0;
        if st.a_en == 0 {
            tmp = 32767;
        }
        st.lt_a_en_zero = noise_est_ar1_qx(tmp, st.lt_a_en_zero, 6554); // alpha=0.2, Q15
    }
}

/// `noise_est_fx`: noise energy estimation (the noise energy is updated in case of a noise-only
/// frame), and the frame features the classifiers and the DTX use.
///
/// `tmp_n` is the temporary noise update and `enr` the averaged band energy of `noise_est_down`
/// (Q_new + QSCALE), `fr_bands` the two half-frames' band energies, `pit` / `cor` the three
/// half-frame open-loop pitches and normalised correlations, `eps_p_h` / `eps_p_l` the high and low
/// parts of the prediction error energies, `rel_e` the relative frame energy (Q8) and `lf_e` the
/// low-frequency bin energies. Outputs: `cor_map_sum` (Q8), `sp_div` with its Q `q_sp_div`,
/// `non_sta_x` (speech / music non-stationarity), `loc_harm` (multi-harmonicity flag) and
/// `sp_floor` (noise floor, Q7).
///
/// The reference also passes `&st->harm_cor_cnt_fx`, `st->Etot_l_lp_fx`, `st->Etot_v_h2_fx`,
/// `&st->bg_cnt_fx` and `st->lgBin_E_fx` (its only call sites); they are the state's own fields
/// here, which the function reads and writes as the reference does through both names.
pub fn noise_est(
    st: &mut EncoderState,
    tmp_n: &[i32],
    pit: &[i16],
    cor: &[i16],
    eps_p_h: &[i16],
    eps_p_l: &[i16],
    etot: i16,
    rel_e: i16,
    corr_shift: i16,
    enr: &[i32],
    fr_bands: &[i32],
    cor_map_sum: &mut i16,
    sp_div: &mut i16,
    q_sp_div: &mut i16,
    non_sta_x: &mut i16,
    loc_harm: &mut i16,
    lf_e: &[i32],
    q_new: i16,
    le_min_scaled: i32,
    sp_floor: &mut i16,
) {
    let vad_bwidth = st.input_bwidth;

    noise_est_energy_ratio(st, lf_e, etot, q_new);

    // Set the threshold for eps & non_sta based on input sampling rate. The reason is that in
    // case of 8kHz sampling input, there is nothing between 4kHz-6.4kHz. In noisy conditions,
    // this makes a fast transition even in noise-only parts, hence producing a "higher order"
    // spectral envelope => the epsP ratio is much less effective.
    let limits = if sub(vad_bwidth, NB) != 0 {
        // WB input
        EpsThresholds {
            th_eps: TH_EPS16_FX,   // Q11
            th_sta: TH_STA16_FX,   // Q10
            cor_min: COR_MIN16_FX, // Q15
            cor_max: COR_MAX16_FX, // Q15
        }
    } else {
        // NB input
        EpsThresholds {
            th_eps: TH_EPS8_FX,
            th_sta: TH_STA8_FX,
            cor_min: COR_MIN8_FX,
            cor_max: COR_MAX8_FX,
        }
    };

    // Estimation of pitch stationarity
    // pc = abs(pit[0] - pitO) + abs(pit[1] - pit[0])   needed in signal_clas()
    let wtmp = abs_s(sub(pit[0], st.pit_o));
    let wtmp1 = abs_s(sub(pit[1], pit[0]));
    let pc = add(wtmp, wtmp1);

    let mut ltmp = l_deposit_h(corr_shift);
    ltmp = l_mac(ltmp, cor[0], 10923);
    ltmp = l_mac(ltmp, cor[1], 10923);
    let wtmp = mac_r(ltmp, cor[2], 10923);

    let mut tmp_pc = pc;
    if sub(wtmp, limits.cor_min) < 0 {
        tmp_pc = TH_PC_FX; // low correlation -> probably inactive signal
    }

    st.pit_o = pit[1]; // Update

    // Multi-harmonic analysis
    *loc_harm = multi_harm(
        &st.lg_bin_e,
        &mut st.old_s,
        &mut st.cor_map,
        &mut st.multi_harm_limit,
        st.total_brate,
        st.bwidth,
        &mut st.cor_strong_limit,
        &mut st.mean_avr_dyn,
        &mut st.last_sw_dyn,
        cor_map_sum,
        sp_floor,
    );

    // Detection of frames with non-stationary spectral content
    let spec_div = noise_est_spectral_diversity(st, fr_bands, sp_div, q_sp_div);

    // Detection of frames with high energy content in high frequencies
    let noise_char = noise_est_noise_character(st, fr_bands, q_new, vad_bwidth);

    // save the 2 last spectra per crit. bands for the future
    let (previous, current) = (
        st.fr_bands1,
        &fr_bands[NB_BANDS as usize..2 * NB_BANDS as usize],
    );
    st.fr_bands2 = previous;
    st.fr_bands1.copy_from_slice(current);

    // Non-stationarity estimation for each band. Handicap high E frames in average computing
    let NonStationarity {
        mut non_sta,
        mut lnon_sta2,
        non_sta_b,
    } = noise_est_band_loop(
        st,
        enr,
        rel_e,
        spec_div,
        limits.th_sta,
        q_new,
        le_min_scaled,
        non_sta_x,
    );

    if sub(etot, -1280) < 0 {
        non_sta = l_deposit_l(1024); // 1.0 in Q10
        lnon_sta2 = l_deposit_l(1024); // 1.0 in Q10
    }

    let lim_etot = 5120.max(etot); // 20.0f Q8
    let lim_etot_sq = extract_h(l_shl_r(l_mult(lim_etot, lim_etot), 1)); // Q2

    // Allow use of quicker filter during init - if needed (ini_frame < 150): the two branches of
    // the reference are the same.
    // st->Etot_st_est = 0.25f * lim_Etot + (1.0f-0.25F) * st->Etot_st_est;
    st.etot_st_est = mac_r(l_mult(8192, lim_etot), 24576, st.etot_st_est);
    // st->Etot_sq_st_est = 0.25f * lim_Etot * lim_Etot + (1.0f-0.25f) * st->Etot_sq_st_est;
    st.etot_sq_st_est = mac_r(l_mult(8192, lim_etot_sq), 24576, st.etot_sq_st_est);

    let st_e_var_est = sub(
        st.etot_sq_st_est,
        extract_h(l_shl_r(l_mult(st.etot_st_est, st.etot_st_est), 1)),
    );

    // Count frames since last correlation or harmonic event, and the energy based pause length
    noise_est_event_counters(st, cor, etot, *loc_harm, st_e_var_est);

    // Linear predition efficiency 0 to 2 order and 2 to 16 order
    let prediction = noise_est_prediction_efficiency(st, eps_p_h, eps_p_l);

    // long term extensions of frame features
    noise_est_long_term(st, etot, non_sta, limits.th_sta, *loc_harm);

    // Background noise adaptation enable flag
    noise_est_activity(
        st, cor, eps_p_h, eps_p_l, etot, tmp_pc, noise_char, *loc_harm, non_sta, lnon_sta2, &limits,
    );

    let detectors = noise_est_detectors(st, etot, non_sta, non_sta_b, &prediction);
    noise_est_update_background(st, tmp_n, etot, non_sta_b, &detectors, le_min_scaled);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_the_band_energies_with_the_minimum() {
        let mut bckr = [9i32; 20];
        let mut enr_o = [9i32; 20];
        let mut ave = [9i32; 20];
        let mut pit_o = 9i16;
        let mut s = [9i16; 12];
        let [a, b, c, d, e, f, g, h, i, j, k, l] = &mut s;
        noise_est_init(
            a, b, &mut bckr, &mut enr_o, &mut ave, &mut pit_o, c, d, e, f, g, h, i, j, k, l,
        );
        assert!(bckr
            .iter()
            .chain(&enr_o)
            .chain(&ave)
            .all(|&v| v == i32::from(E_MIN_FX)));
        assert_eq!(pit_o, 0);
        assert_eq!(s[..2], [0, 0]); // total noise, first update flag
        assert_eq!(s[2], 6); // aEn
        assert_eq!(s[10..], [5120, 1600]);
    }

    #[test]
    fn the_first_frames_reset_the_energy_tracks_to_the_frame_energy() {
        let (mut l, mut h, mut l_lp, mut last, mut v_h2, mut dyn_lp, mut lp) =
            (1, 2, 3, 4, 5, 6, 7);
        noise_est_pre(
            1500,
            1,
            &mut l,
            &mut h,
            &mut l_lp,
            &mut last,
            &mut v_h2,
            &mut dyn_lp,
            0,
            &mut lp,
        );
        assert_eq!([l, h, l_lp, last, lp], [1500; 5]);
        assert_eq!((v_h2, dyn_lp), (0, 0));
    }

    #[test]
    fn a_first_order_recursion_follows_its_driving_value() {
        // Known answers of the reference: halfway at alpha = 0.5.
        assert_eq!(noise_est_ar1_qx(1000, 0, 16384), 500);
        assert_eq!(noise_est_ar1_qx(0, 1000, 16384), 500);
    }

    #[test]
    fn the_natural_logarithm_in_q8_has_the_reference_values() {
        assert_eq!(noise_est_ln_q8(1024, 0, 10), 0);
        assert_eq!(noise_est_ln_q8(1024, 1, 10), 177); // ln 2 = 0.693 -> 177 / 256
        assert_eq!(noise_est_ln_q8(1 << 20, 0, 10), 1774); // ln 1024 = 6.93
        assert_eq!(noise_est_ln_q8(0, 0, 10), -1774); // floored to the energy 1
    }

    #[test]
    fn the_prediction_error_ratio_is_a_fixed_point_quotient() {
        assert_eq!(eps_quota(100, 0, 100, 0, 12), 4096); // 1.0 in Q12
        assert_eq!(eps_quota(400, 0, 100, 0, 12), 16384);
        assert_eq!(eps_quota(100, 0, 200, 0, 11), 1024); // 0.5 in Q11
        assert_eq!(eps_quota(100, 0, 0, 0, 12), 0); // no division by a zero energy
    }

    #[test]
    fn the_downward_update_follows_the_energy_but_never_rises() {
        let mut bands = [0i32; 40];
        bands[..20].fill(2000);
        bands[20..].fill(3000);
        let mut bckr = [4000i32; 20];
        let (mut tmp_n, mut enr) = ([0i32; 20], [0i32; 20]);
        let (mut total_noise, mut v_h2) = (0, 300);
        noise_est_down(
            &bands,
            &mut bckr,
            &mut tmp_n,
            &mut enr,
            0,
            19,
            &mut total_noise,
            1000,
            1200,
            &mut v_h2,
            10,
            1,
        );
        assert!(enr.iter().all(|&e| e == 2500));
        // 0.1 * 2500 + 0.9 * 4000 = 3850: the background estimate drops to it.
        assert!(tmp_n.iter().all(|&e| (3849..=3851).contains(&e)));
        assert_eq!(bckr, tmp_n);
        // A higher input energy does not raise the estimate.
        let before = bckr;
        bands.fill(1_000_000);
        noise_est_down(
            &bands,
            &mut bckr,
            &mut tmp_n,
            &mut enr,
            0,
            19,
            &mut total_noise,
            1000,
            1000,
            &mut v_h2,
            10,
            1,
        );
        assert_eq!(bckr, before);
    }
}
