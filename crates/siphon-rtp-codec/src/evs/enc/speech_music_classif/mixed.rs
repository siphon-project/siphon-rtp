//! TS 26.442 `lib_enc/speech_music_classif_fx.c`: the music / mixed content classification
//! improvement (`music_mixed_classif_improv_fx`) with the spectral analysis, the tonal distribution,
//! the spectral flux and the mode decision it is built from.
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{BUF_LEN, INACTIVE, L_FFT, L_FRAME, N_OLD_BIN_E, UNVOICED};
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::tools::{set16, var_32};
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_add, l_deposit_h, l_deposit_l, l_mac, l_mult, l_shl,
    l_shr, l_shr_r, l_sub, mult_r, norm_l, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::{l_mult0, mac_r};

/// `BUF_LEN`
const BUFFER_LENGTH: usize = BUF_LEN as usize;

/// `spec_analysis_fx`: the spectral peakiness map `p2v_map` (Q7, 127 entries) of the log energy
/// spectrum `bin_e` (Q7): at every spectral peak the peak to valley distance, 0 elsewhere.
pub(super) fn spec_analysis(bin_e: &[i16], p2v_map: &mut [i16]) {
    let mut peak = [0i16; 65];
    let mut valley = [0i16; 65];
    let mut peak_idx = [0i16; 65];
    let mut valey_idx = [0i16; 65];
    let mut p2v = [0i16; 65];

    let mut k: i16 = 0;
    for i in 1..L_FFT / 2 - 2 {
        let i = i as usize;
        if sub(bin_e[i], bin_e[i - 1]) > 0 && sub(bin_e[i], bin_e[i + 1]) > 0 {
            peak[k as usize] = bin_e[i];
            peak_idx[k as usize] = i as i16;
            k = add(k, 1);
        }
    }

    // the reference asserts k + 1 < 65: a frame has at most 62 strict local maxima in 1..126
    peak_idx[k as usize] = -1;
    peak_idx[k as usize + 1] = -1;

    if k == 0 {
        p2v_map[..127].fill(0);
        return;
    }

    let mut m: i16 = 0;
    if sub(bin_e[0], bin_e[1]) < 0 {
        valley[0] = bin_e[0];
        valey_idx[0] = 0;
        m = add(m, 1);
    }

    k = 126;
    let mut i: i16 = 125;
    while i >= 0 {
        if sub(bin_e[i as usize + 1], bin_e[i as usize]) <= 0 {
            break;
        }
        k = i;
        i -= 1;
    }

    for i in 1..k as usize {
        if sub(bin_e[i], bin_e[i - 1]) < 0 && sub(bin_e[i], bin_e[i + 1]) < 0 {
            valley[m as usize] = bin_e[i];
            valey_idx[m as usize] = i as i16;
            m = add(m, 1);
        }
    }

    valley[m as usize] = bin_e[k as usize];
    valey_idx[m as usize] = k;

    k = 0;
    for i in 0..m as usize {
        if sub(peak_idx[k as usize], valey_idx[i]) > 0
            && sub(peak_idx[k as usize], valey_idx[i + 1]) < 0
        {
            p2v[k as usize] = sub(shl(peak[k as usize], 1), add(valley[i], valley[i + 1]));
            k = add(k, 1);
        }
    }

    p2v_map[..127].fill(0);
    for i in 0..k as usize {
        p2v_map[peak_idx[i] as usize] = p2v[i];
    }
}

/// `tonal_dist_fx`: from the peakiness map count the tonal peaks (above 55 and above 80 in Q7) in
/// the low band and in total, sum the high band peakiness and push all four into their history
/// buffers.
pub(super) fn tonal_dist(
    p2v_map: &[i16],
    buf_pkh: &mut [i16],
    buf_ntonal: &mut [i16],
    buf_ntonal2: &mut [i16],
    buf_ntonal_lf: &mut [i16],
) {
    // find number of tonals, number of tonals at low-band, spectral peakiness at high-band
    let mut pk = l_deposit_l(0);
    let mut ntonal: i16 = 0;
    let mut ntonal2: i16 = 0;
    let mut ntonal_lf: i16 = 0;

    for &value in &p2v_map[..64] {
        if sub(value, 7040) > 0 {
            ntonal = add(ntonal, 1);
        }
        if sub(value, 10240) > 0 {
            ntonal2 = add(ntonal2, 1);
            ntonal_lf = add(ntonal_lf, 1);
        }
    }

    for &value in &p2v_map[64..127] {
        if value != 0 {
            pk = l_add(pk, i32::from(value)); // Q7
        }
        if sub(value, 7040) > 0 {
            ntonal = add(ntonal, 1);
        }
        if sub(value, 10240) > 0 {
            ntonal2 = add(ntonal2, 1);
        }
    }

    let last = BUFFER_LENGTH - 1;
    for i in 0..last {
        buf_pkh[i] = buf_pkh[i + 1];
        buf_ntonal[i] = buf_ntonal[i + 1];
        buf_ntonal2[i] = buf_ntonal2[i + 1];
        buf_ntonal_lf[i] = buf_ntonal_lf[i + 1];
    }
    buf_pkh[last] = extract_l(l_shr_r(pk, 6)); // Q1
    buf_ntonal[last] = ntonal;
    buf_ntonal2[last] = ntonal2;
    buf_ntonal_lf[last] = ntonal_lf;
}

/// `flux_fx`: the spectral flux of the log energy spectrum `bin_e` against the one 60 ms ago over
/// the bins with a peak, pushed into `buf_flux` (unless an attack hangover prevents it); the
/// three spectra history `old_bin_e` shifts by one frame.
pub(super) fn flux(
    bin_e: &[i16],
    p2v_map: &[i16],
    old_bin_e: &mut [i16],
    buf_flux: &mut [i16],
    attack_hangover: i16,
    dec_mov: i16,
) {
    let n_old = N_OLD_BIN_E as usize;
    let mut l_flux = l_deposit_l(0);
    let mut cnt: i16 = 0;

    for i in 0..n_old {
        if p2v_map[i] != 0 {
            l_flux = l_add(l_flux, i32::from(abs_s(sub(bin_e[i], old_bin_e[i])))); // Q7
            cnt = add(cnt, 1);
        }
    }

    let mut flux = 640;
    if cnt != 0 {
        let tmp = div_s(1, cnt); // Q15
        flux = extract_l(mult_32_16(l_flux, tmp)); // Q7
    }

    if sub(flux, 2560) > 0 && sub(dec_mov, 26214) > 0 {
        flux = 2560;
    }

    // shift the spectra history: old[0] <- old[1], old[1] <- old[2], old[2] <- bin_e
    for i in 0..n_old {
        old_bin_e[i] = old_bin_e[n_old + i];
        old_bin_e[n_old + i] = old_bin_e[2 * n_old + i];
        old_bin_e[2 * n_old + i] = bin_e[i];
    }

    if attack_hangover <= 0 {
        buf_flux.copy_within(1..BUFFER_LENGTH, 0);
        buf_flux[BUFFER_LENGTH - 1] = flux;
    }
}

/// The mean of `len` of the values of `buffer` ending at its end, summed in 32 bits (`shift`: left
/// shift of every value) and scaled by `inv_len` (Q15).
fn buffer_mean(buffer: &[i16], len: usize, shift: i16, inv_len: i16) -> i32 {
    let mut l_tmp = l_deposit_l(0);
    for &value in &buffer[BUFFER_LENGTH - len..BUFFER_LENGTH] {
        l_tmp = l_add(l_tmp, l_shl(i32::from(value), shift));
    }
    mult_32_16(l_tmp, inv_len)
}

/// `mode_decision_fx`: the music (1) / speech (0) decision of the buffered features (spectral flux,
/// LP error tilt, high band peakiness, correlation map, tonal peak counts and the log probability
/// differences) over the last `len` frames; `dec_mov` is the moving average of the decision
/// (Q15), which a very clear decision sets to 0 or 32767. `lps` / `lpm` are the speech / music log
/// probabilities of the frame.
#[allow(clippy::too_many_lines)]
fn mode_decision(
    lps: i16,
    lpm: i16,
    len: i16,
    dec_mov: &mut i16,
    buf_flux: &[i16],
    buf_eps_p_tilt: &[i16],
    buf_pkh: &[i16],
    buf_cor_map_sum: &[i16],
    buf_ntonal: &[i16],
    buf_ntonal2: &[i16],
    buf_ntonal_lf: &[i16],
    buf_dlp: &[i16],
) -> i16 {
    let mut mode: i16 = i16::from(*dec_mov > 16384);
    let buf_len = BUF_LEN;

    if sub(len, 5) <= 0 {
        return mode;
    }

    if sub(len, 10) < 0 {
        let inv_len = div_s(1, len); // Q15
        let n = len as usize;

        let m_pkh = extract_l(buffer_mean(buf_pkh, n, 0, inv_len)); // Q1
        let m_cor_map_sum = extract_l(buffer_mean(buf_cor_map_sum, n, 0, inv_len)); // Q8

        let mut tmp: i16 = 0;
        for i in 0..n {
            tmp = add(tmp, shl(buf_ntonal[BUFFER_LENGTH - n + i], 2)); // Q2
        }
        let m_ntonal = mult_r(tmp, inv_len); // Q2

        let v_eps_p_tilt = var_32(&buf_eps_p_tilt[BUFFER_LENGTH - n..], 15, len); // Q31

        let mut voiced_cnt: i16 = 0;
        for i in (4..=9).rev() {
            if buf_dlp[i] > 0 {
                voiced_cnt = add(voiced_cnt, 1);
            }
        }

        if (sub(m_pkh, 2200) > 0
            || l_sub(v_eps_p_tilt, 171_799) < 0
            || sub(m_cor_map_sum, 25600) > 0)
            && voiced_cnt < 4
        {
            mode = 1;
        } else if sub(m_ntonal, 108) > 0 && voiced_cnt < 4 {
            // 27 in Q2
            mode = 1;
        }
    } else {
        let mut voiced_cnt: i16 = 0;
        for i in 0..10 {
            if buf_dlp[i] > 0 {
                voiced_cnt = add(voiced_cnt, 1);
            }
        }

        let inv_len: i16 = 3277; // Q15
        let m_flux10 = extract_l(buffer_mean(buf_flux, 10, 2, inv_len)); // Q9
        let mut m_pkh = extract_l(buffer_mean(buf_pkh, 10, 0, inv_len)); // Q1
        let mut m_cor_map_sum = extract_l(buffer_mean(buf_cor_map_sum, 10, 0, inv_len)); // Q8
        let mut v_eps_p_tilt = var_32(&buf_eps_p_tilt[BUFFER_LENGTH - 10..], 15, 10); // Q31

        let mut l_tmp = l_deposit_l(0);
        for i in 0..5 {
            l_tmp = l_add(l_tmp, l_shl(i32::from(buf_flux[BUFFER_LENGTH - 5 + i]), 2));
            // Q9
        }
        l_tmp = mult_32_16(l_tmp, 6554); // Q9
        let tmp = extract_l(l_tmp); // Q9

        if (sub(m_flux10, 4352) < 0
            || (l_sub(v_eps_p_tilt, 2_147_484) < 0 && sub(m_flux10, 6144) < 0)
            || sub(m_pkh, 2100) > 0
            || sub(m_cor_map_sum, 25600) > 0)
            && sub(voiced_cnt, 3) < 0
            && sub(tmp, 7680) < 0
        {
            *dec_mov = 32767;
            return 1;
        }

        if sub(m_flux10, 8192) > 0
            || (sub(m_flux10, 7680) > 0 && voiced_cnt > 2)
            || sub(tmp, 9728) > 0
            || (sub(buf_flux[59], 2560) >= 0 && sub(lps, lpm) > 0)
        {
            *dec_mov = 0;
            return 0;
        }

        for i in 10..len {
            let inv_len = div_s(1, i); // Q15
            let n = i as usize;
            let m_flux = extract_l(buffer_mean(buf_flux, n, 2, inv_len)); // Q9
            m_pkh = extract_l(buffer_mean(buf_pkh, n, 0, inv_len)); // Q1
            m_cor_map_sum = extract_l(buffer_mean(buf_cor_map_sum, n, 0, inv_len)); // Q8
            v_eps_p_tilt = var_32(&buf_eps_p_tilt[BUFFER_LENGTH - n..], 15, i); // Q31

            if ((sub(m_flux, add(6144, mult_r(1638, shl(sub(len, 10), 9)))) < 0
                && sub(m_flux10, 7680) < 0)
                || l_sub(
                    v_eps_p_tilt,
                    l_add(214_748, l_shl(l_mult0(19327, len - 10), 1)),
                ) < 0
                || sub(m_pkh, sub(2100, extract_l(l_mult0(10, sub(len, 10))))) > 0
                || sub(
                    m_cor_map_sum,
                    sub(24320, extract_l(l_mult0(77, sub(len, 10)))),
                ) > 0)
                && sub(voiced_cnt, 3) < 0
            {
                return 1;
            }
        }

        if sub(len, buf_len) == 0 {
            let n = len as usize;
            let mut tmp: i16 = 0;
            for i in 0..n {
                tmp = add(tmp, shl(buf_ntonal[i], 2)); // Q2
            }
            let m_ntonal = mult_r(tmp, 546); // Q2

            let mut tmp: i16 = 0;
            for i in 0..n {
                tmp = add(tmp, buf_ntonal_lf[i]); // Q0
            }
            let mut tmp1: i16 = 0;
            for i in 0..n {
                tmp1 = add(tmp1, buf_ntonal2[i]); // Q0
            }

            let mut lf_ntonal_ratio: i16 = 0;
            if tmp1 != 0 {
                lf_ntonal_ratio = div_s(tmp, tmp1); // Q15
            }

            if sub(m_ntonal, 72) > 0 || sub(lf_ntonal_ratio, 6554) < 0 {
                mode = 1;
            } else if sub(m_ntonal, 4) < 0 {
                mode = 0;
            }
        }
    }

    mode
}

/// The Q(`q_eps_p` - 4) sum of `eps_p[i] * |eps_p[i + offset] / eps_p_max|`-like terms of
/// `music_mixed_classif_improv_fx`: each term is `eps_p[term_index]` (Q`q_eps_p`) times the ratio
/// `eps_p[ratio_index] / eps_p_max` (Q15), or minus the maximum itself when the ratio index holds
/// the maximum.
fn eps_p_ratio_term(
    eps_p: &[i32],
    eps_p_max: i32,
    ratio_index: usize,
    term_index: usize,
    q_eps_p: i16,
) -> i32 {
    let mut expn = norm_l(eps_p[ratio_index]);
    let mut fracn = extract_h(l_shl(eps_p[ratio_index], expn));
    expn = sub(sub(30, expn), q_eps_p);
    let expd = norm_l(eps_p_max);
    let fracd = extract_h(l_shl(eps_p_max, expd));
    let expd = sub(sub(30, expd), q_eps_p);
    let scale = shr(sub(fracd, fracn), 15);
    fracn = shl(fracn, scale);
    expn = sub(expn, scale);
    let mut tmp = div_s(fracn, fracd); // Q(15+expd-expn)
    tmp = shl(tmp, sub(expn, expd)); // Q15
    let l_tmp = mult_32_16(eps_p[term_index], tmp); // Q_epsP
    l_shr(l_tmp, 4) // Q(Q_epsP-4)
}

/// `music_mixed_classif_improv_fx`: improve the first stage decision `sp_aud_decision1` for music
/// and mixed content from long term features of the frame history kept in `st` (spectral flux,
/// LP error tilt, tonal peaks, correlation map, percussion detection and the moving average of
/// the decision). `new_inp` is the new input signal (`L_FRAME` samples), `eps_p` the LP prediction
/// errors (Q`q_eps_p`), `etot` the total frame energy (Q8).
pub(super) fn music_mixed_classif_improv(
    st: &mut EncoderState,
    new_inp: &[i16],
    sp_aud_decision1: &mut i16,
    vad_flag: i16,
    voicing: &[i16],
    eps_p: &[i32],
    q_eps_p: i16,
    etot: i16,
    old_cor: i16,
    cor_map_sum: i16,
) {
    let mut p2v_map = [0i16; 128];
    let mut max_spl: i16 = 0;
    for &sample in &new_inp[..L_FRAME as usize] {
        max_spl = abs_s(sample).max(max_spl);
    }

    if vad_flag == 0 || sub(sub(st.lp_speech, st.lp_noise), 6400) < 0 {
        // 25 in Q8
        st.dec_mov = 16384;
        st.dec_mov1 = 16384;
        if vad_flag == 0 {
            st.onset_cnt = 0;
        }
        return;
    }

    st.onset_cnt = add(st.onset_cnt, 1);
    st.onset_cnt = st.onset_cnt.min(9);

    if sub(st.onset_cnt, 1) == 0 {
        set16(&mut st.buf_flux, -12800, BUF_LEN); // -100.0 in Q7
    }

    spec_analysis(&st.lg_bin_e, &mut p2v_map);

    let mut log_max_spl: i16 = 0;
    if max_spl != 0 {
        let l_tmp = l_deposit_h(max_spl); // Q16
        let exp = norm_l(l_tmp);
        let frac = log2_norm_lc(l_shl(l_tmp, exp));
        let exp = sub(sub(30, exp), 16);
        let l_tmp = mpy_32_16(exp, frac, 28391); // Q12
        log_max_spl = round_word(l_shl(l_tmp, 11)); // Q7
    }

    let lt_diff = sub(log_max_spl, st.mov_log_max_spl); // Q7

    for i in 0..3 {
        st.buf_etot[i] = st.buf_etot[i + 1];
    }
    st.buf_etot[3] = etot;

    let mut percus_flag: i16 = 0;
    if sub(sub(st.buf_etot[1], st.buf_etot[0]), 1536) > 0
        && sub(st.buf_etot[2], st.buf_etot[1]) < 0
        && sub(sub(st.buf_etot[1], st.lp_speech), 768) > 0
    {
        // 3 in Q8
        let tmp = mac_r(
            l_mac(l_mult(voicing[0], 8192), voicing[1], 8192),
            old_cor,
            16384,
        );
        if sub(sub(st.buf_etot[1], st.buf_etot[3]), 768) > 0
            && sub(st.buf_etot[3], st.buf_etot[2]) < 0
            && sub(tmp, 24576) < 0
        {
            // 0.75 in Q15
            if sub(st.dec_mov, 26214) > 0 {
                // 0.8 in Q15
                percus_flag = 1;
            } else if sub(old_cor, 24576) < 0
                && sub(voicing[0], 24576) < 0
                && sub(voicing[1], 24576) < 0
                && sub(st.old_lt_diff[0], 1280) > 0
            {
                percus_flag = 1;
            }
        }
    }

    if sub(sub(st.buf_etot[3], st.buf_etot[2]), 1536) > 0
        && sub(st.dec_mov, 29491) > 0
        && sub(sub(etot, st.lp_speech), 1280) > 0
        && sub(st.old_lt_diff[0], 640) > 0
    {
        st.attack_hangover = 3;
    }

    if sub(voicing[0], 29491) > 0 && sub(voicing[1], 29491) > 0 {
        if sub(log_max_spl, st.mov_log_max_spl) > 0 {
            st.mov_log_max_spl =
                round_word(l_mac(l_mult(31130, st.mov_log_max_spl), 1638, log_max_spl));
        // Q7
        } else {
            st.mov_log_max_spl =
                round_word(l_mac(l_mult(32604, st.mov_log_max_spl), 164, log_max_spl));
            // Q7
        }
    }

    st.old_lt_diff[0] = st.old_lt_diff[1];
    st.old_lt_diff[1] = lt_diff;

    flux(
        &st.lg_bin_e,
        &p2v_map,
        &mut st.old_bin_e,
        &mut st.buf_flux,
        st.attack_hangover,
        st.dec_mov,
    );

    st.attack_hangover = sub(st.attack_hangover, 1);
    st.attack_hangover = st.attack_hangover.max(0);

    let mut len: i16 = 0;
    for i in (0..BUFFER_LENGTH).rev() {
        if st.buf_flux[i] < 0 {
            break;
        }
        len = add(len, 1);
    }

    if sub(percus_flag, 1) == 0 {
        set16(&mut st.buf_flux[BUFFER_LENGTH - len as usize..], 640, len); // 5 in Q7
    }

    let mut ftmp: i32 = 0;
    let mut ftmp1: i32 = 0;
    let mut eps_p_max = i32::MIN;

    for i in 1..=16 {
        eps_p_max = eps_p_max.max(eps_p[i]);
    }

    for i in 1..16usize {
        if l_sub(eps_p[i], eps_p_max) == 0 {
            let l_tmp = mult_32_16(eps_p[i], -32768); // Q_epsP
            ftmp = l_sub(ftmp, l_shr(l_tmp, 4)); // Q(Q_epsP-4)
        } else {
            ftmp = l_add(ftmp, eps_p_ratio_term(eps_p, eps_p_max, i, i, q_eps_p));
        }
    }

    for i in 1..16usize {
        if l_sub(eps_p[i], eps_p_max) == 0 {
            let l_tmp = mult_32_16(eps_p[i + 1], -32768); // Q_epsP
            ftmp1 = l_sub(ftmp1, l_shr(l_tmp, 4)); // Q(Q_epsP-4)
        } else if l_sub(eps_p[i + 1], eps_p_max) == 0 {
            let l_tmp = mult_32_16(eps_p[i], -32768); // Q_epsP
            ftmp1 = l_sub(ftmp1, l_shr(l_tmp, 4)); // Q(Q_epsP-4)
        } else {
            ftmp1 = l_add(ftmp1, eps_p_ratio_term(eps_p, eps_p_max, i, i + 1, q_eps_p));
        }
    }

    let mut expn = norm_l(ftmp1);
    let mut fracn = extract_h(l_shl(ftmp1, expn));
    expn = sub(sub(30, expn), q_eps_p - 4);
    let mut expd = norm_l(ftmp);
    let fracd = round_word(l_shl(ftmp, expd));
    expd = sub(sub(30, expd), sub(q_eps_p, 4));
    let scale = shr(sub(fracd, fracn), 15);
    fracn = shl(fracn, scale);
    expn = sub(expn, scale);
    let tmp = div_s(fracn, fracd); // Q(15+expd-expn)
    let eps_p_tilt = shl(tmp, sub(expn, expd)); // Q15

    st.buf_eps_p_tilt.copy_within(1..BUFFER_LENGTH, 0);
    st.buf_eps_p_tilt[BUFFER_LENGTH - 1] = eps_p_tilt;

    tonal_dist(
        &p2v_map,
        &mut st.buf_pkh,
        &mut st.buf_ntonal,
        &mut st.buf_ntonal2,
        &mut st.buf_ntonal_lf,
    );

    st.buf_cor_map_sum.copy_within(1..BUFFER_LENGTH, 0);
    st.buf_cor_map_sum[BUFFER_LENGTH - 1] = cor_map_sum;

    st.buf_dlp.copy_within(1..10, 0);
    st.buf_dlp[9] = sub(st.lps, st.lpm);

    let mut dec = mode_decision(
        st.lps,
        st.lpm,
        len,
        &mut st.dec_mov,
        &st.buf_flux,
        &st.buf_eps_p_tilt,
        &st.buf_pkh,
        &st.buf_cor_map_sum,
        &st.buf_ntonal,
        &st.buf_ntonal2,
        &st.buf_ntonal_lf,
        &st.buf_dlp,
    );

    if sub(len, 30) > 0 {
        if dec == 0 {
            st.dec_mov = mult_r(31785, st.dec_mov); // Q15
            st.dec_mov1 = mult_r(31785, st.dec_mov1); // Q15
        } else {
            st.dec_mov = add(mult_r(31785, st.dec_mov), 983); // Q15
            st.dec_mov1 = add(mult_r(31785, st.dec_mov1), 983); // Q15
        }
    }

    if (sub(st.coder_type_raw, UNVOICED) == 0 || sub(st.coder_type_raw, INACTIVE) == 0)
        && sub(etot, 384) > 0
        && sub(st.buf_ntonal2[59], 2) < 0
    {
        st.uv_cnt1 = sub(st.uv_cnt1, 8);
    } else {
        st.uv_cnt1 = add(st.uv_cnt1, 1);
    }

    st.uv_cnt1 = st.uv_cnt1.min(300);
    st.uv_cnt1 = st.uv_cnt1.max(0);

    st.lt_uv_cnt1 = round_word(l_mac(
        l_mult(29491, st.lt_uv_cnt1),
        3277,
        shl(st.uv_cnt1, 6),
    )); // Q6

    if sub(dec, 1) == 0 && sub(st.dec_mov1, 6554) < 0 && sub(st.lt_uv_cnt1, 12800) < 0 {
        dec = 0;
    }

    if sub(dec, 1) == 0 {
        *sp_aud_decision1 = 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flat_spectrum_has_no_peaks() {
        let bin_e = [1000i16; 128];
        let mut p2v_map = [7i16; 127];
        spec_analysis(&bin_e, &mut p2v_map);
        assert!(p2v_map.iter().all(|&v| v == 0));
    }

    #[test]
    fn a_comb_spectrum_has_peakiness_at_its_peaks() {
        let mut bin_e = [0i16; 128];
        for (i, value) in bin_e.iter_mut().enumerate() {
            *value = match i % 4 {
                2 => 2000,
                0 => 100,
                _ => 50,
            };
        }
        let mut p2v_map = [0i16; 127];
        spec_analysis(&bin_e, &mut p2v_map);
        assert!(p2v_map[2] > 0);
        assert_eq!(p2v_map[3], 0);
        assert!(p2v_map[..127].iter().filter(|&&v| v > 0).count() > 10);
    }

    #[test]
    fn the_tonal_distribution_pushes_one_value_per_buffer() {
        let mut p2v_map = [0i16; 127];
        p2v_map[10] = 11000; // above both thresholds, low band
        p2v_map[70] = 8000; // above the first threshold, high band
        let (mut pkh, mut nt, mut nt2, mut ntlf) = ([0i16; 60], [0i16; 60], [0i16; 60], [0i16; 60]);
        tonal_dist(&p2v_map, &mut pkh, &mut nt, &mut nt2, &mut ntlf);
        assert_eq!((nt[59], nt2[59], ntlf[59]), (2, 1, 1));
        assert_eq!(pkh[59], extract_l(l_shr_r(8000, 6)));
    }

    #[test]
    fn a_short_history_keeps_the_moving_average_decision() {
        let mut dec_mov = 20000;
        let zeros = [0i16; 60];
        let dlp = [0i16; 10];
        let mode = mode_decision(
            0,
            0,
            4,
            &mut dec_mov,
            &zeros,
            &zeros,
            &zeros,
            &zeros,
            &zeros,
            &zeros,
            &zeros,
            &dlp,
        );
        assert_eq!(mode, 1);
        dec_mov = 100;
        let mode = mode_decision(
            0,
            0,
            4,
            &mut dec_mov,
            &zeros,
            &zeros,
            &zeros,
            &zeros,
            &zeros,
            &zeros,
            &zeros,
            &dlp,
        );
        assert_eq!(mode, 0);
    }
}
