//! TS 26.442 `lib_enc/eval_pit_contr_fx.c`: evaluation of the time-domain (pitch) contribution of
//! the generic audio coder (TS 26.445 §5.2.3.1.4): the highest band in which the pitch
//! contribution of the excitation correlates with the residual, and the signalling of it.

use crate::evs::basop::{mult_32_16, mult_32_32};
use crate::evs::cnst::{
    ACELP_8K00, ACELP_9K60, BAND1K2, CFREQ_BITRATE, INACTIVE, IND_ES_PRED, IND_PIT_CONTR_IDX,
    L_FRAME16K, L_SUBFR, MBANDS_LOC, NB, NB_SUBFR, TAG_ACELP_SUBFR_LOOP_END,
    TAG_ACELP_SUBFR_LOOP_START,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::math_op::isqrt_lc;
use crate::evs::com::tools::{copy, minimum, set16};
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{MFREQ_BINDIV_LOC_FX, MFREQ_LOC_DIV_25, MFREQ_LOC_Q2FX, SM_TABLE_FX};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_shr_r,
    l_sub, mult_r, norm_l, norm_s, round_word, shl, shr_r, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0, mac_r};

/// `NB_VOIC_FX`.
const NB_VOIC_FX: i16 = 13;
/// `DIV_NB_VOIC_FX`.
const DIV_NB_VOIC_FX: i16 = 2521;
/// `ALPA_FX`.
const ALPA_FX: i16 = 31130;
/// `ALPAM1_FX`.
const ALPAM1_FX: i16 = (32768_i32 - 31130) as i16;
/// `BETA_FX`.
const BETA_FX: i16 = 819;
/// `HANGOVER_DELAY`.
const HANGOVER_DELAY: i16 = 2;

/// `Pit_exc_contribution_len_fx`: the bin up to which the pitch contribution `dct_pitex` of the
/// excitation is kept (above it, it is faded out and zeroed), from its correlation with the DCT of
/// the residual `dct_res` per band. The contribution is dropped altogether (and the indices of the
/// subframe loop removed from the list of indices) when the time-domain contribution is not
/// worthwhile. `hangover` is the hangover of the switching between the two. Returns the bin
/// (`last_pit_bin`); the index of the band is pushed to the list of indices.
#[allow(clippy::too_many_lines)]
pub fn pit_exc_contribution_len(
    st: &mut EncoderState,
    dct_res: &[i16],
    dct_pitex: &mut [i16],
    pitch_buf: &mut [i16],
    nb_subfr: i16,
    hangover: &mut i16,
    coder_type: i16,
    qnew: i16,
) -> i16 {
    let mut corr_dct_pit = [0i16; MBANDS_LOC as usize];
    let mut corr_dct_pit_tmp = [0i16; MBANDS_LOC as usize];
    let mut mbands_loc = MBANDS_LOC - 2;
    if sub(st.l_frame, L_FRAME16K) == 0 {
        mbands_loc = MBANDS_LOC;
    }
    let mbands = mbands_loc as usize;

    let mut low_pit = 0i16;
    minimum(pitch_buf, nb_subfr, &mut low_pit);
    let exp1 = norm_s(low_pit);
    let tmp = shl(low_pit, exp1);
    let tmp = div_s(12800, tmp); // 15-6-exp1 (-> 9-exp1)
    let f1st_harm = shr_r(tmp, sub(5, exp1)); // Q4
    let f8th_harm = extract_l(l_shr_r(l_mult0(f1st_harm, 8), 2)); // Q2

    let mut freq: i16 = 0;
    let ener_init = l_shl(3, ((2 * i32::from(qnew)) - 5) as i16); // (0.1 -> 3 in Q5) 2*Qnew

    // up to maximum allowed voiced critical band
    for i in 0..mbands {
        let mut corr_tmp = l_deposit_l(0);
        let mut ener_res = l_add(ener_init, 0);
        let mut ener_pit = l_add(ener_init, 0);
        for j in 0..MFREQ_BINDIV_LOC_FX[i] {
            let at = (add(j, freq)) as usize;
            let tmp_ex = mult_r(dct_pitex[at], 8192);
            let tmp_res = mult_r(dct_res[at], 8192);
            corr_tmp = l_mac0(corr_tmp, tmp_res, tmp_ex); // 2*Qnew
            ener_res = l_mac0(ener_res, tmp_res, tmp_res); // 2*Qnew
            ener_pit = l_mac0(ener_pit, tmp_ex, tmp_ex); // 2*Qnew
        }
        let mut l_tmp1 = mult_32_32(ener_res, ener_pit);
        let exp2 = norm_l(l_tmp1);
        l_tmp1 = l_shl(l_tmp1, exp2);
        let mut exp_norm = sub(30, exp2);
        l_tmp1 = isqrt_lc(l_tmp1, &mut exp_norm);
        let norm = extract_h(l_tmp1); // 15-exp_norm
        l_tmp1 = l_shl(mult_32_16(corr_tmp, norm), exp_norm);
        corr_dct_pit[i] = round_word(l_shl(l_tmp1, 14)); // Q14
        freq = add(freq, MFREQ_BINDIV_LOC_FX[i]);
    }

    let val_thrs: i16 = 8192;
    let mut tmp = mac_r(l_mult(ALPA_FX, corr_dct_pit[0]), ALPAM1_FX, corr_dct_pit[1]); // Qnew
    tmp = tmp.max(val_thrs);
    corr_dct_pit_tmp[0] = shl(sub(tmp, val_thrs), 1);

    // up to maximum allowed voiced critical band
    for i in 1..mbands - 1 {
        let mut l_tmp = l_mult(BETA_FX, corr_dct_pit[i - 1]);
        l_tmp = l_mac(l_tmp, BETA_FX, corr_dct_pit[i + 1]);
        tmp = mac_r(l_tmp, ALPA_FX, corr_dct_pit[i]);
        tmp = tmp.max(val_thrs);
        corr_dct_pit_tmp[i] = shl(sub(tmp, val_thrs), 1);
    }
    let i = mbands - 1;
    tmp = mac_r(
        l_mult(ALPA_FX, corr_dct_pit[i]),
        ALPAM1_FX,
        corr_dct_pit[i - 1],
    ); // Qnew
    tmp = tmp.max(val_thrs);
    corr_dct_pit_tmp[i] = shl(sub(tmp, val_thrs), 1);

    copy(&corr_dct_pit_tmp, &mut corr_dct_pit, mbands_loc);

    let mut l_tmp1 = l_mult(DIV_NB_VOIC_FX, corr_dct_pit[0]); // Qnew
    for &value in &corr_dct_pit[1..NB_VOIC_FX as usize] {
        l_tmp1 = l_mac(l_tmp1, DIV_NB_VOIC_FX, value);
    }
    let mut av_corr = round_word(l_tmp1); // Qnew

    let mut last_pit_band: i16 = 0;
    av_corr = round_word(l_shl(l_mult0(av_corr, 6400), 16 - 12)); // Q14*Q0-12=Q2
    if l_sub(st.core_brate, i32::from(ACELP_9K60)) < 0 {
        // Correlation really poor at low rate, time domain still valid
        av_corr = shl(av_corr, 1); // Q2
    }

    let mut min_corr = abs_s(sub(MFREQ_LOC_Q2FX[0], av_corr)); // Q2

    // up to maximum allowed voiced critical band
    for (i, &mfreq) in MFREQ_LOC_Q2FX.iter().enumerate().take(mbands).skip(1) {
        let ftmp = abs_s(sub(mfreq, av_corr)); // Q2
        if sub(ftmp, min_corr) < 0 {
            last_pit_band = i as i16;
            min_corr = ftmp;
        }
    }

    if sub(f8th_harm, MFREQ_LOC_Q2FX[last_pit_band as usize]) > 0 {
        // The table ends with a value above any harmonic frequency the search can reach; stop at
        // its last entry rather than read past it.
        loop {
            last_pit_band = add(last_pit_band, 1);
            if last_pit_band as usize >= MFREQ_LOC_Q2FX.len() - 1
                || sub(f8th_harm, MFREQ_LOC_Q2FX[last_pit_band as usize]) < 0
            {
                break;
            }
        }
    }

    if sub(last_pit_band, 7 + BAND1K2) > 0
        && (l_sub(st.core_brate, i32::from(CFREQ_BITRATE)) < 0 || sub(st.bwidth, NB) == 0)
    {
        // Added for 9.1
        last_pit_band = 7 + BAND1K2;
    } else if sub(last_pit_band, 10 + BAND1K2) > 0
        && l_sub(st.core_brate, i32::from(CFREQ_BITRATE)) >= 0
    {
        last_pit_band = add(10, BAND1K2);
    }

    let mut time_flg: i16;
    // 19661 is 1.5 * GPIT_THR, 13107 is GPIT_THR
    let tmp_dec: i16 = i16::from(
        (st.mem_last_pit_band > 0
            && sub(st.old_corr, 16384) > 0
            && sub(st.mold_corr, 16384) > 0
            && sub(st.lt_gpitch, 19661) >= 0)
            || sub(last_pit_band, 6) > 0
            || (sub(last_pit_band, 4) >= 0
                && sub(st.lt_gpitch, 19661) >= 0
                && sub(st.old_corr, 22938) > 0)
            || (sub(last_pit_band, BAND1K2) > 0
                && sub(st.mold_corr, 26214) > 0
                && sub(st.lt_gpitch, 13107) >= 0),
    );

    if (st.mem_last_pit_band == 0 && sub(tmp_dec, 1) == 0)
        || (st.mem_last_pit_band > 0 && tmp_dec == 0)
    {
        if *hangover == 0 {
            time_flg = tmp_dec;
            *hangover = HANGOVER_DELAY;
        } else {
            time_flg = 0;
            if st.mem_last_pit_band > 0 {
                time_flg = 1;
            }
            *hangover = sub(*hangover, 1);
            if *hangover < 0 {
                *hangover = 0;
            }
        }
    } else {
        time_flg = tmp_dec;
        *hangover = HANGOVER_DELAY;
    }

    let mut pit_contr_idx: i16;
    let last_pit_bin: i16;
    if sub(time_flg, 1) == 0 || sub(coder_type, INACTIVE) != 0 || st.gsc_noisy_speech != 0 {
        if l_sub(st.core_brate, i32::from(ACELP_9K60)) < 0 && sub(low_pit, 4096) < 0 {
            last_pit_band = add(9, BAND1K2);
            if sub(st.bwidth, NB) == 0 {
                last_pit_band = add(7, BAND1K2);
            }
        } else if l_sub(st.core_brate, i32::from(ACELP_9K60)) < 0 && sub(low_pit, 8192) < 0 {
            last_pit_band = add(5, BAND1K2);
        } else if l_sub(st.core_brate, i32::from(ACELP_9K60)) < 0 {
            last_pit_band = add(3, BAND1K2);
        } else if sub(last_pit_band, add(BAND1K2, 1)) < 0 {
            last_pit_band = add(BAND1K2, 1);
        }

        last_pit_bin = MFREQ_LOC_DIV_25[last_pit_band as usize];
        st.bpf_off = 0;

        let mut max_len = sub(st.l_frame, last_pit_bin);
        if sub(st.bwidth, NB) == 0 {
            max_len = sub(160, last_pit_bin);
        }
        let len = if sub(max_len, 80) < 0 { max_len } else { 80 };

        let bin = last_pit_bin as usize;
        if l_sub(st.core_brate, i32::from(ACELP_8K00)) == 0 && sub(st.bwidth, NB) != 0 {
            dct_pitex[bin..bin + max_len.max(0) as usize].fill(0);
        } else {
            for i in 0..len.max(0) as usize {
                dct_pitex[i + bin] = mult_r(dct_pitex[i + bin], SM_TABLE_FX[i]);
            }
            for i in len.max(0) as usize..max_len.max(0) as usize {
                dct_pitex[i + bin] = 0;
            }
        }
        st.mem_last_pit_band = last_pit_band;
        pit_contr_idx = sub(last_pit_band, BAND1K2);
    } else {
        set16(dct_pitex, 0, st.l_frame);
        st.bpf_off = 1;
        last_pit_bin = 0;
        pit_contr_idx = 0;
        st.mem_last_pit_band = 0;

        set16(pitch_buf, shl(L_SUBFR, 6), NB_SUBFR);

        for i in TAG_ACELP_SUBFR_LOOP_START..TAG_ACELP_SUBFR_LOOP_END {
            let indice = &mut st.ind_list[i as usize];
            if indice.nb_bits != -1 {
                st.nb_bits_tot = sub(st.nb_bits_tot, indice.nb_bits);
                indice.nb_bits = -1;
            }
        }
        let indice = &mut st.ind_list[IND_ES_PRED as usize];
        if indice.nb_bits != -1 {
            st.nb_bits_tot = sub(st.nb_bits_tot, indice.nb_bits);
            indice.nb_bits = -1;
        }
    }

    if l_sub(st.core_brate, i32::from(CFREQ_BITRATE)) < 0 {
        if l_sub(st.core_brate, i32::from(ACELP_9K60)) < 0 {
            if pit_contr_idx > 0 {
                pit_contr_idx = 1;
            }
            if sub(coder_type, INACTIVE) == 0 {
                push_indice(st, IND_PIT_CONTR_IDX, pit_contr_idx as u16, 1);
            }
        } else {
            push_indice(st, IND_PIT_CONTR_IDX, pit_contr_idx as u16, 3);
        }
    } else {
        push_indice(st, IND_PIT_CONTR_IDX, pit_contr_idx as u16, 4);
    }
    last_pit_bin
}
