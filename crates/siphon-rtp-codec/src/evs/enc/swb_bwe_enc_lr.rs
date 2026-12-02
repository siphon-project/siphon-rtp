//! TS 26.442 `lib_enc/swb_bwe_enc_lr_fx.c`: the low rate SWB bandwidth extension of the HQ core
//! at 13.2 and 16.4 kbps (TS 26.445 §5.3.4.2.6): the lag search of the high band subbands in the
//! smoothed coded low band, the harmonic noise generation and the level adjustment.
//!
//! `Overflow`: [`get_subband_corr_index2_har`] clears it before its search loop and reads it once
//! per candidate lag; the only operators that can raise it between the clear and the read are the
//! two `L_mac` accumulations of that candidate (see the comment at the read). Nothing else in this
//! file reads it. `Carry`: not read.

#![allow(clippy::needless_range_loop)]

use crate::evs::basop::{l_extract_lc, mpy_32_16_1, mult_32_16};
use crate::evs::cnst::{
    HQ_HARMONIC, IND_LAGINDICES, IND_NOISEG, L_FRAME32K, NB_SWB_SUBBANDS, NB_SWB_SUBBANDS_HAR,
    NB_SWB_SUBBANDS_HAR_SEARCH_SB, N_NBIGGEST_PULSEARCH, N_NBIGGEST_SEARCH_LRG_B, SWB_HAR_RAN1,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::math_op::pow2;
use crate::evs::com::swb_bwe_com_lr::{
    convert_lag_indices_pls2smp, find_n_biggest2_simple_fx_har, genhf_noise,
    get_synthesized_spec_thin_out, getlag_gains, gettonl_scalfact, har_est, hf_parinitiz,
    noise_extr_corcod, noiseinj_hf, spectrumsmooth_noiseton, sqrt_32n_16, ton_ene_est, GainItemFx,
};
use crate::evs::com::tools::{copy32, set16, set32};
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    BITS_LAGINDICES_MODE0_HAR_FX, BITS_LAGINDICES_MODENORMAL_FX, GAIN_TABLE_SWB_BWE_FX,
    SUBBAND_OFFSETS_SUB5_13P2KBPS_HAR_FX, SUBBAND_SEARCH_OFFSETS_13P2KBPS_HAR_FX,
    SUBBAND_SEARCH_OFFSETS_FX,
};
use crate::itu::basic_ops::{
    abs_s, add, extract_h, extract_l, l_abs, l_add, l_deposit_h, l_deposit_l, l_mac, l_msu, l_mult,
    l_shl, l_shr, norm_l, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::l_comp;
use crate::itu::stl2009::div_l;

const FRAME_32K: usize = L_FRAME32K as usize;
const SUBBANDS: usize = NB_SWB_SUBBANDS as usize;
const PULSEARCH: usize = N_NBIGGEST_PULSEARCH as usize;

/// `L_or`.
fn l_or(a: i32, b: i32) -> i32 {
    a | b
}

/// `L_mac` and whether it saturated (the reference's `Overflow` side effect).
fn l_mac_overflowing(l_var3: i32, var1: i16, var2: i16) -> (i32, bool) {
    let exact = i64::from(l_var3) + 2 * i64::from(var1) * i64::from(var2);
    (
        l_mac(l_var3, var1, var2),
        exact > i64::from(i32::MAX) || exact < i64::from(i32::MIN),
    )
}

/// `GetSubbandCorrIndex2_har_fx`: the lag in `pred_buf` (the smoothed low band, `pred_buf_len`
/// long) whose window of `f_len` samples best correlates with the `f_len` high band coefficients
/// `l_in_buf` over the `n_zero` positions of the dominant components `g_item`. The search is
/// limited to `max_lag` lags around the previous best `prev_frame_bstindx`, which is updated.
pub fn get_subband_corr_index2_har(
    l_in_buf: &[i32],
    f_len: i16,
    pred_buf: &[i16],
    pred_buf_len: i16,
    max_lag: i16,
    g_item: &[GainItemFx],
    n_zero: i16,
    prev_frame_bstindx: &mut i16,
) -> i16 {
    let exp_safe_e: i16 = 4;
    let mut ibuf = [0i16; FRAME_32K];
    let mut pbuf = [0i16; FRAME_32K];
    let flen = f_len.max(0) as usize;

    let mut l_tmp = l_deposit_l(0);
    for &value in &l_in_buf[..flen] {
        l_tmp = l_or(l_tmp, l_abs(value));
    }
    let exp_norm = norm_l(l_tmp);
    let exp_shift = sub(exp_norm, exp_safe_e);

    for i in 0..flen {
        ibuf[i] = extract_h(l_shl(l_in_buf[i], exp_shift)); // Qi+exp_shift-16
    }
    for i in 0..pred_buf_len.max(0) as usize {
        pbuf[i] = shr(pred_buf[i], exp_safe_e); // Qss-exp_safe_e
    }

    let mut best_idx: i16 = 0;
    let mut l_lag_corr_sq = l_deposit_l(0);
    let mut l_lag_energy: i32 = 0x7FFF_FFFF;

    let n1 = 0i16.max(sub(*prev_frame_bstindx, shr(max_lag, 1)));
    let n2 = if *prev_frame_bstindx < 0 {
        sub(max_lag, 1)
    } else {
        sub(max_lag, 1).min(add(*prev_frame_bstindx, shr(max_lag, 1)))
    };
    let mut ptr_pbuf = n1.max(0) as usize;

    // find the best lag
    let mut i = n1;
    while i <= n2 {
        // get the energy
        let mut l_energy = l_deposit_l(0);
        // Overflow = 0 before the loop and after every read; only the L_mac below can raise it
        let mut overflow = false;
        for j in 0..flen {
            let (sum, saturated) =
                l_mac_overflowing(l_energy, pbuf[ptr_pbuf + j], pbuf[ptr_pbuf + j]); // Q*2-1
            l_energy = sum;
            overflow |= saturated;
        }

        // get cross-correlation
        if l_energy != 0 {
            let mut l_corr = l_deposit_l(0);
            for item in &g_item[..n_zero.max(0) as usize] {
                let index = item.gain_index as usize;
                let (sum, saturated) =
                    l_mac_overflowing(l_corr, ibuf[index], pbuf[ptr_pbuf + index]); // Q*2-1
                l_corr = sum;
                overflow |= saturated;
            }

            let mut exp_norm = norm_l(l_corr);
            exp_norm = sub(exp_norm, 1); // added for Overflow 0x8000 * 0x8000 -> Overflow
            let mut l_corr_sq = l_shl(l_corr, exp_norm);
            let corr_sq_hi = extract_h(l_corr_sq);
            l_corr_sq = l_mult(corr_sq_hi, corr_sq_hi);
            l_corr_sq = l_shr(l_corr_sq, shl(exp_norm, 1).min(31)); // (QCorr-16)*2+1

            // The operators since the clear that can saturate are the L_mac accumulations above:
            // L_shl(L_corr, norm_l - 1) and L_mult(hi, hi) stay inside 31 bits (hi < 2^14), and the
            // L_shr by a negative count only happens for L_corr == 0 where L_corr_sq is 0.
            if overflow {
                l_corr_sq = 0;
            }

            // normalize for L_lagCorr_sq and L_corr_sq
            let mut l_buf = l_or(l_lag_corr_sq, l_corr_sq);
            let exp_corr = norm_l(l_buf);
            let corr_sq = extract_h(l_shl(l_corr_sq, exp_corr));
            let lag_corr_sq = extract_h(l_shl(l_lag_corr_sq, exp_corr));

            // normalize for L_lagEnergy and L_energy
            l_buf = l_or(l_lag_energy, l_energy);
            let exp_energy = norm_l(l_buf);
            let energy = extract_h(l_shl(l_energy, exp_energy));
            let lag_energy = extract_h(l_shl(l_lag_energy, exp_energy));

            if l_msu(l_mult(lag_corr_sq, energy), corr_sq, lag_energy) < 0 {
                best_idx = i;
                l_lag_corr_sq = l_add(l_corr_sq, 0);
                l_lag_energy = l_add(l_energy, 0);
            }
        }
        ptr_pbuf += 1;
        i += 1;
    }

    if l_lag_corr_sq == 0 && *prev_frame_bstindx < 0 {
        best_idx = 0;
    } else if l_lag_corr_sq == 0 {
        best_idx = *prev_frame_bstindx;
    }

    *prev_frame_bstindx = best_idx;
    best_idx
}

/// `getswbindices_har_fx`: the lag index (`lag_indices`) of each of the harmonic mode's search
/// subbands, found by correlating the dominant components of the original high band `l_yos`
/// against the smoothed coded low band `y2` (`prev_frame_bstindx` is updated).
pub fn getswbindices_har(
    l_yos: &[i32],
    exp_ref_buf: i16,
    y2: &[i16],
    n_bands_search: i16,
    lag_indices: &mut [i16],
    prev_frame_bstindx: &mut [i16],
    swb_lowband: i16,
    subband_offsets: &[i16],
    sb_width: &[i16],
    subband_search_offset: &[i16],
) {
    let mut nbiggest = [GainItemFx::default(); NB_SWB_SUBBANDS_HAR_SEARCH_SB as usize * PULSEARCH];
    let mut n_nbiggestsearch = [0i16; NB_SWB_SUBBANDS_HAR as usize];
    let mut search_offset = [0i16; NB_SWB_SUBBANDS_HAR_SEARCH_SB as usize];
    let mut nlags = [0i16; NB_SWB_SUBBANDS_HAR_SEARCH_SB as usize];
    let mut low_freqsgnl = [0i16; FRAME_32K];
    let bands = n_bands_search.clamp(0, NB_SWB_SUBBANDS_HAR_SEARCH_SB) as usize;

    // Get the number of HF groups for performing Similarity search
    for sb in 0..bands {
        nlags[sb] = shl(1, BITS_LAGINDICES_MODE0_HAR_FX[sb]);
    }

    let mut j: i16 = 0;
    for sb in 0..bands {
        // Find NBiggest samples in HF Groups
        let from = add(swb_lowband, subband_offsets[sb]) as usize;
        find_n_biggest2_simple_fx_har(
            &l_yos[from..],
            exp_ref_buf,
            &mut nbiggest[j as usize..],
            sb_width[sb],
            &mut n_nbiggestsearch[sb],
            N_NBIGGEST_PULSEARCH,
        );
        search_offset[sb] = subband_search_offset[sb];
        j = add(j, N_NBIGGEST_PULSEARCH);
    }

    // Similarity Search for the HF spectrum
    for sb in 0..bands {
        if sb == 0 {
            // copy SSmoothed LF Spectrum
            let start = sub(search_offset[sb], shr(nlags[sb], 1)) as usize;
            let tmp = add(sb_width[sb], nlags[sb]) as usize;
            low_freqsgnl[..tmp].copy_from_slice(&y2[start..start + tmp]);
        } else {
            // copy SSmoothed LF Spectrum
            let mut k = 0usize;
            let tmp = sub(search_offset[sb], add(sb_width[sb], shr(nlags[sb], 1)));
            let mut j = add(search_offset[sb], shr(nlags[sb], 1));
            while j > tmp {
                low_freqsgnl[k] = y2[j as usize];
                k += 1;
                j -= 1;
            }
        }
        // correlation b/w HF spectrum Group1 of length sbLen and decoded LF spectrum
        let from = add(swb_lowband, subband_offsets[sb]) as usize;
        lag_indices[sb] = get_subband_corr_index2_har(
            &l_yos[from..],
            sb_width[sb],
            &low_freqsgnl,
            add(sb_width[sb], nlags[sb]),
            nlags[sb],
            &nbiggest[sb * PULSEARCH..],
            n_nbiggestsearch[sb],
            &mut prev_frame_bstindx[sb],
        );
    }
}

/// `GetSubbandCorrIndex2_pulsestep_fx`: the lag, counted in non-zero components of the smoothed
/// low band `pred_buf` from its start, whose window of `f_len` samples (of the noise filled
/// `pred_buf_ni`) best correlates with the high band `l_in_buf` over the `n_zero` dominant
/// components `gi`. `pred_buf_ma` is the moving average of `pred_buf_ni`.
pub fn get_subband_corr_index2_pulsestep(
    l_in_buf: &[i32],
    pred_buf: &[i16],
    pred_buf_ma: &[i16],
    f_len: i16,
    max_lag: i16,
    gi: &[GainItemFx],
    n_zero: i16,
    ssearch_buflim: i16,
    pred_buf_ni: &[i16],
) -> i16 {
    let mut hi_buf = [0i16; FRAME_32K];
    let mut ss_buf_ni = [0i16; FRAME_32K];
    let flen = f_len.max(0) as usize;
    let mut ib_flag = false;
    let mut abs_pos: i16 = 0;
    let mut best_idx: i16 = -1;
    let mut l_lag_corr_sq = l_deposit_l(0);
    let mut l_lag_energy: i32;
    let mut pred_at = 0usize;

    // This part must be computed on parent function.
    let exp_norm_ss: i16 = 2;
    let j = add(ssearch_buflim, f_len);
    for i in 0..j.max(0) as usize {
        ss_buf_ni[i] = shr(pred_buf_ni[i], exp_norm_ss); // Qss+exp_norm_ss
    }

    let mut l_temp = l_deposit_l(0);
    for &value in &l_in_buf[..flen] {
        l_temp = l_or(l_temp, l_abs(value));
    }
    let exp_norm_hi = sub(norm_l(l_temp), 3); // max 109 < 2^7, sspectrum is sparse, it isn't need 4

    for i in 0..flen {
        hi_buf[i] = extract_h(l_shl(l_in_buf[i], exp_norm_hi)); // Qsh+exp_norm_hi-16
    }

    // Get the initial energy for zero lag
    while pred_buf[pred_at] == 0 && sub(abs_pos, ssearch_buflim) < 0 {
        pred_at += 1;
        abs_pos = add(abs_pos, 1);
    }

    if sub(abs_pos, ssearch_buflim) == 0 {
        pred_at -= 1;
        abs_pos = sub(abs_pos, 1);
    }

    let mut ss_at = abs_pos.max(0) as usize;
    let mut l_energy = l_deposit_l(0);
    for i in 0..flen {
        l_energy = l_mac(l_energy, ss_buf_ni[ss_at + i], ss_buf_ni[ss_at + i]); // (Qss-exp_norm_ss)*2+1
    }
    l_lag_energy = l_add(l_energy, 0);

    // Find the best lag
    for i in 0..max_lag {
        // Get the energy, remove the old and update with the new energy index
        l_energy = l_deposit_l(0);
        for j in 0..flen {
            l_energy = l_mac(l_energy, ss_buf_ni[ss_at + j], ss_buf_ni[ss_at + j]);
        }

        // Get cross-correlation
        if l_energy != 0 {
            let mut l_corr = l_deposit_l(0);
            for item in &gi[..n_zero.max(0) as usize] {
                let index = item.gain_index as usize;
                l_corr = l_mac(l_corr, hi_buf[index], pred_buf_ma[index]); // Qsh+Qss+1
            }

            let mut exp_norm = norm_l(l_corr);
            exp_norm = sub(exp_norm, 1); // added for Overflow 0x8000 * 0x8000 -> Overflow
            let mut l_corr_sq = l_shl(l_corr, exp_norm);
            let corr = extract_h(l_corr_sq);
            l_corr_sq = l_mult(corr, corr);
            l_corr_sq = l_shr(l_corr_sq, shl(exp_norm, 1).min(31)); // (QCorr-16)*2+1

            // normalize for L_lagCorr_sq and L_corr_sq
            let mut l_buf = l_or(l_lag_corr_sq, l_corr_sq);
            exp_norm = norm_l(l_buf); // overflow allowed
            let corr_sq = extract_h(l_shl(l_corr_sq, exp_norm));
            let lag_corr_sq = extract_h(l_shl(l_lag_corr_sq, exp_norm));

            // normalize for L_lagEnergy and L_energy
            l_buf = l_or(l_lag_energy, l_energy);
            exp_norm = norm_l(l_buf); // overflow allowed
            let energy = extract_h(l_shl(l_energy, exp_norm));
            let lag_energy = extract_h(l_shl(l_lag_energy, exp_norm));

            l_buf = l_or(l_lag_corr_sq, l_corr_sq);
            let l_buf2 = l_msu(l_mult(lag_corr_sq, energy), corr_sq, lag_energy);
            if l_buf == 0 || l_buf2 < 0 {
                best_idx = i;
                l_lag_corr_sq = l_add(l_corr_sq, 0);
                l_lag_energy = l_add(l_energy, 0);
            }
        }
        pred_at += 1;
        ss_at += 1;
        abs_pos = abs_pos.wrapping_add(1);

        while pred_buf[pred_at] == 0 && sub(abs_pos, ssearch_buflim) < 0 {
            pred_at += 1;
            ss_at += 1;
            abs_pos = add(abs_pos, 1);
        }

        if sub(abs_pos, ssearch_buflim) >= 0 {
            if sub(best_idx, -1) == 0 {
                ib_flag = true;
            }
            break;
        }
    }

    if ib_flag {
        best_idx = 0;
    }
    best_idx
}

/// `GetSWBIndices_fx`: the lag index of each of the `n_bands_search` subbands for the normal mode,
/// by the partial search of [`get_subband_corr_index2_pulsestep`]. `gi` receives the dominant
/// components of every subband (`N_NBIGGEST_PULSEARCH` each). The reference passes the same
/// buffer as `pred_buf` and `pred_buf_ni`.
pub fn get_swb_indices(
    pred_buf: &[i16],
    l_target_buf: &[i32],
    qsh: i16,
    n_bands_search: i16,
    sb_width: &[i16],
    lag_indices: &mut [i16],
    pred_buf_len: i16,
    gi: &mut [GainItemFx],
    subband_offsets: &[i16],
    pred_buf_ni: &[i16],
) {
    let mut n_nbiggestsearch = [0i16; SUBBANDS];
    let mut search_offset = [0i16; SUBBANDS];
    let mut nlags = [0i16; SUBBANDS];
    let mut sspectra_ma = [0i16; FRAME_32K];
    let bands = n_bands_search.clamp(0, NB_SWB_SUBBANDS) as usize;

    // Initializations
    let exp_ref_buf = qsh;
    let mut j: i16 = 0;
    for sb in 0..bands {
        find_n_biggest2_simple_fx_har(
            &l_target_buf[subband_offsets[sb] as usize..],
            exp_ref_buf,
            &mut gi[j as usize..],
            sb_width[sb],
            &mut n_nbiggestsearch[sb],
            N_NBIGGEST_PULSEARCH,
        );
        j = add(j, N_NBIGGEST_PULSEARCH);
    }

    // Selection of most representative subband (full search)
    for sb in 0..bands {
        nlags[sb] = shl(1, BITS_LAGINDICES_MODENORMAL_FX[sb]);
    }
    search_offset[..bands].copy_from_slice(&SUBBAND_SEARCH_OFFSETS_FX[..bands]);

    sspectra_ma[0] = add(shr(pred_buf_ni[0], 1), shr(pred_buf_ni[1], 1));
    let tmp = sub(pred_buf_len, 1) as usize;
    let mut sb = 1usize;
    while sb < tmp {
        // sspectra_ma[sb] = (predBuf[sb-1] + predBuf[sb] + predBuf[sb+1])/3.0f
        let mut l_temp = l_mult(pred_buf_ni[sb], 10922); // 10922 = 0.33333 (Q15)
        l_temp = l_add(l_temp, l_mult(pred_buf_ni[sb - 1], 10922));
        l_temp = l_add(l_temp, l_mult(pred_buf_ni[sb + 1], 10922)); // Qss+15+1
        sspectra_ma[sb] = round_word(l_temp);
        sb += 1;
    }
    sspectra_ma[sb] = add(shr(pred_buf_ni[sb - 1], 1), shr(pred_buf_ni[sb], 1));

    // Partial search for rest of subbands except the last which is fixed
    for sb in 0..bands {
        let sb_len = sb_width[sb];
        let ssearch_buflim = sub(pred_buf_len, add(sb_len, search_offset[sb]));
        let offset = search_offset[sb] as usize;
        lag_indices[sb] = get_subband_corr_index2_pulsestep(
            &l_target_buf[subband_offsets[sb] as usize..],
            &pred_buf[offset..],
            &sspectra_ma[offset..],
            sb_len,
            nlags[sb],
            &gi[sb * PULSEARCH..],
            n_nbiggestsearch[sb],
            ssearch_buflim,
            &pred_buf_ni[offset..],
        );
    }
}

/// What `gethar_noisegn_fx` takes besides the encoder state and the spectra.
pub struct HarNoiseInput<'a> {
    /// `sbWidth`: band width for SWB
    pub sb_width: &'a [i16],
    /// `lagIndices`
    pub lag_indices: &'a [i16],
    /// `bands`: all band number
    pub bands: i16,
    /// `har_bands`: harmonic band number
    pub har_bands: i16,
    /// `fLenLow`: low frequency band width
    pub f_len_low: i16,
    /// `fLenHigh`: SWB band width
    pub f_len_high: i16,
    /// `subband_offsets`
    pub subband_offsets: &'a [i16],
    /// `subband_search_offset`
    pub subband_search_offset: &'a [i16],
    /// `band_start`
    pub band_start: &'a [i16],
    /// `band_end`
    pub band_end: &'a [i16],
    /// `band_width`
    pub band_width: &'a [i16],
    /// `Qbe`: Q value for the band energy
    pub qbe: i16,
    /// `har_freq_est2`
    pub har_freq_est2: i16,
    /// `pos_max_hfe2`
    pub pos_max_hfe2: i16,
}

/// `gethar_noisegn_fx`: generate the high frequency noise of the harmonic mode, pick (and write,
/// `IND_NOISEG`) its level and estimate the tonal energy of the bands. `l_xsynth_har` receives the
/// synthesised high band, `pk_sf` / `pul_res` the dominant components.
pub fn gethar_noisegn(
    st: &mut EncoderState,
    l_spectra: &[i32],
    qsl: i16,
    noise_flr: &[i16],
    qss: i16,
    l_xsynth_har: &mut [i32],
    input: &HarNoiseInput,
    l_band_energy: &[i32],
    l_be_tonal: &mut [i32],
    qbe_l: &mut i16,
    sspectra: &[i16],
    pul_res: &mut [i16],
    pk_sf: &mut [GainItemFx],
) {
    let HarNoiseInput {
        sb_width,
        lag_indices,
        bands,
        har_bands,
        f_len_low,
        f_len_high,
        subband_offsets,
        subband_search_offset,
        band_start,
        band_end,
        band_width,
        qbe,
        har_freq_est2,
        pos_max_hfe2,
    } = *input;
    let mut l_xsynth_har_sft = [0i32; FRAME_32K];
    let mut l_hfspec_sft = [0i32; FRAME_32K];
    let mut l_hfspec = [0i32; FRAME_32K];
    let mut get_pk = [GainItemFx::default(); N_NBIGGEST_SEARCH_LRG_B as usize];
    let mut n_nbiggestsearch: i16 = 0;
    let high = f_len_high.max(0) as usize;

    // Generate HF noise
    genhf_noise(
        noise_flr,
        qss,
        l_xsynth_har,
        qsl,
        sspectra,
        bands,
        har_bands,
        har_freq_est2,
        pos_max_hfe2,
        pul_res,
        pk_sf,
        f_len_low,
        f_len_high,
        sb_width,
        lag_indices,
        subband_offsets,
        subband_search_offset,
    );

    let low = f_len_low as usize;
    l_hfspec[..high].copy_from_slice(&l_spectra[low..low + high]);
    find_n_biggest2_simple_fx_har(
        &l_hfspec,
        qsl,
        &mut get_pk,
        f_len_high,
        &mut n_nbiggestsearch,
        N_NBIGGEST_SEARCH_LRG_B,
    );
    for item in &get_pk[..n_nbiggestsearch.max(0) as usize] {
        l_hfspec[item.gain_index as usize] = 0;
    }

    let mut l_temp = 0i32;
    for &value in &l_hfspec[..high] {
        l_temp = l_or(l_temp, l_abs(value));
    }
    let exp_norm_g1 = norm_l(l_temp);
    for i in 0..high {
        l_hfspec_sft[i] = l_shl(l_hfspec[i], exp_norm_g1);
    }

    l_temp = 0;
    for &value in &l_xsynth_har[..high] {
        l_temp = l_or(l_temp, l_abs(value));
    }
    let exp_norm_g2 = norm_l(l_temp);
    for i in 0..high {
        l_xsynth_har_sft[i] = l_shl(l_xsynth_har[i], exp_norm_g2);
    }

    let exp_safe: i16 = 4;
    let mut l_g1 = l_deposit_l(0);
    let mut l_g2 = l_deposit_l(0);
    for i in 0..high {
        let mut temp = round_word(l_shr(l_hfspec_sft[i], exp_safe));
        l_g1 = l_mac(l_g1, temp, temp); // 4: safe shift
        temp = round_word(l_shr(l_xsynth_har_sft[i], exp_safe));
        l_g2 = l_mac(l_g2, temp, temp); // 4: safe shift
    }

    // g = (float) log10(sqrt(g1/g2));  Div Part
    let mut exp_normn = norm_l(l_g1);
    exp_normn = sub(exp_normn, 1);
    let mut exp_normd = norm_l(l_g2);
    let temp = extract_h(l_shl(l_g2, exp_normd));
    exp_normd = sub(exp_normd, 16);

    let mut imin: i16 = 0;
    if l_g1 != 0 && temp != 0 {
        let div = div_l(l_shl(l_g1, exp_normn), temp);
        // SQRT Part
        let mut sqrt: i16 = 0;
        let mut qsqrt: i16 = 0;
        sqrt_32n_16(
            l_deposit_h(div),
            add(
                add(
                    sub(exp_normn, exp_normd),
                    shl(sub(exp_norm_g1, exp_norm_g2), 1),
                ),
                15,
            ),
            &mut sqrt,
            &mut qsqrt,
        ); // (exp_normn-exp_normd+(exp_norm_g1-exp_norm_g2)*2 -1)+16

        // Log10 Part
        let mut g: i16 = 0;
        if sqrt > 0 {
            let mut l_temp = l_deposit_l(sqrt);
            let mut exp = norm_l(l_temp);
            let frac = log2_norm_lc(l_shl(l_temp, exp));
            exp = sub(30, exp);
            exp = sub(exp, qsqrt);
            l_temp = l_comp(exp, frac);

            l_temp = mpy_32_16_1(l_temp, 19728); // log(2)/log(10) = 19728.3 (Q16), Q17
            l_temp = l_shl(l_temp, 13); // Q17+13=30, 30-16=14
            g = round_word(l_temp);
        }

        let gqlevs: i16 = 4;
        let mut dmin: i16 = 32767;
        imin = 0;
        for i in 0..gqlevs {
            // `g_fx - gain_table[i]` is int arithmetic narrowed to Word16 by the call to abs_s
            let d = abs_s(g.wrapping_sub(GAIN_TABLE_SWB_BWE_FX[i as usize]));
            if sub(d, dmin) < 0 {
                dmin = d;
                imin = i;
            }
        }
    }

    push_indice(st, IND_NOISEG, imin as u16, 2);

    // g = (float) pow(10.0f, gain_table[imin]);
    let mut l_temp = l_mult(GAIN_TABLE_SWB_BWE_FX[imin as usize], 27213); // Q14+Q13+1=Q28, log(10)/log(2)=3.3219
    l_temp = l_shr(l_temp, 12); // Q28-Q12 -> Q16
    let (temp_hi, temp_lo) = l_extract_lc(l_temp);
    let qg = sub(14, temp_hi);
    let mut g = extract_l(pow2(14, temp_lo));
    g = shl(g, sub(11, qg));

    ton_ene_est(
        l_xsynth_har,
        qsl,
        l_be_tonal,
        qbe_l,
        l_band_energy,
        qbe,
        band_start,
        band_end,
        band_width,
        f_len_low,
        f_len_high,
        bands,
        har_bands,
        g,
        pk_sf,
        qss,
        pul_res,
    );
}

/// What `EncodeSWBSubbands_fx` takes besides the encoder state and the spectra.
pub struct EncodeSwbSubbandsInput<'a> {
    /// `QsL`: Q value for `L_spectra`
    pub qsl: i16,
    /// `fLenLow`: lowband length
    pub f_len_low: i16,
    /// `fLenHigh`: highband length
    pub f_len_high: i16,
    /// `nBands`: number of subbands
    pub n_bands: i16,
    /// `nBands_search`: number of subbands to be searched for BWE
    pub n_bands_search: i16,
    /// `sbWidth`: subband lengths
    pub sb_width: &'a [i16],
    /// `subband_offsets`: subband offset for BWE
    pub subband_offsets: &'a [i16],
    /// `BANDS`: total number of bands
    pub bands: i16,
    /// `band_start`
    pub band_start: &'a [i16],
    /// `band_end`
    pub band_end: &'a [i16],
    /// `Qbe`: Q value of the band energy
    pub qbe: i16,
    /// `p2a_flags`
    pub p2a_flags: &'a [i16],
    /// `hqswb_clas`
    pub hqswb_clas: i16,
    /// `har_bands`: number of harmonic LF bands
    pub har_bands: i16,
    /// `subband_search_offset`
    pub subband_search_offset: &'a [i16],
    /// `band_width`
    pub band_width: &'a [i16],
}

/// `EncodeSWBSubbands_fx`: code the high band of the spectrum `l_spectra` (the coded low band in
/// front, the original high band behind it) and replace the high band by its synthesis.
/// `l_spectra_ni` is the noise injected spectrum, `l_band_energy` the band energies (Q`qbe`).
pub fn encode_swb_subbands(
    st: &mut EncoderState,
    l_spectra: &mut [i32],
    input: &EncodeSwbSubbandsInput,
    lag_indices: &mut [i16],
    l_band_energy: &[i32],
    l_spectra_ni: &[i32],
    ni_seed: &mut i16,
) {
    let EncodeSwbSubbandsInput {
        qsl,
        f_len_low,
        f_len_high,
        n_bands,
        n_bands_search,
        sb_width,
        subband_offsets,
        bands,
        band_start,
        band_end,
        qbe,
        p2a_flags,
        hqswb_clas,
        har_bands,
        subband_search_offset,
        band_width,
    } = *input;
    let mut sspectra = [0i16; FRAME_32K];
    let mut sspectra_ni = [0i16; FRAME_32K];
    let mut sspectra_diff = [0i16; FRAME_32K];
    let mut l_be_tonal = [0i32; SWB_HAR_RAN1 as usize];
    let mut l_th_g = [0i32; SUBBANDS];
    let mut pk_sf = [GainItemFx::default(); SUBBANDS * 8];
    let mut pul_res = [0i16; SUBBANDS];
    let mut nbiggest = [GainItemFx::default(); SUBBANDS * PULSEARCH];
    let mut l_xsynth_har = [0i32; FRAME_32K]; // Qs
    let mut lag_gains = [0i16; SUBBANDS];
    let mut qlag_gains = [0i16; SUBBANDS];
    let mut qss: i16 = 0;
    let mut qbe_l: i16 = 0;
    let mut har_freq_est1: i16 = 0;
    let mut har_freq_est2: i16 = 0;
    let mut flag_dis: i16 = 1;
    let pos_max_hfe2: i16;
    let low = f_len_low as usize;
    let first_hf_band = sub(bands, NB_SWB_SUBBANDS);

    set16(&mut sspectra, 0, f_len_low);
    set16(&mut sspectra_ni, 0, f_len_low);
    set32(&mut l_xsynth_har, 0, L_FRAME32K);
    set16(&mut pul_res, 0, NB_SWB_SUBBANDS);

    if sub(hqswb_clas, HQ_HARMONIC) == 0 {
        pos_max_hfe2 = har_est(
            l_spectra,
            f_len_low,
            &mut har_freq_est1,
            &mut har_freq_est2,
            &mut flag_dis,
            &mut st.prev_frm_hfe2,
            subband_search_offset,
            sb_width,
            &mut st.prev_stab_hfe2,
        );
        noise_extr_corcod(
            l_spectra,
            l_spectra_ni,
            &mut sspectra,
            &mut sspectra_diff,
            &mut sspectra_ni,
            f_len_low,
            st.prev_hqswb_clas,
            &mut st.prev_ni_ratio,
            &mut qss,
        );
        // Find best indices for each group
        getswbindices_har(
            l_spectra,
            qsl,
            &sspectra_ni,
            n_bands_search,
            lag_indices,
            &mut st.prev_frm_index,
            f_len_low,
            subband_offsets,
            sb_width,
            subband_search_offset,
        );

        // Write the indices into the bitstream
        for k in 0..n_bands_search.max(0) as usize {
            push_indice(
                st,
                IND_LAGINDICES,
                lag_indices[k] as u16,
                BITS_LAGINDICES_MODE0_HAR_FX[k],
            );
        }

        if flag_dis == 0
            && (sub(har_freq_est2, SWB_HAR_RAN1) != 0 || sub(har_freq_est2, st.prev_frm_hfe2) != 0)
        {
            har_freq_est2 = add(har_freq_est2, lag_indices[0]);
        }

        let noise_input = HarNoiseInput {
            sb_width,
            lag_indices,
            bands,
            har_bands,
            f_len_low,
            f_len_high,
            subband_offsets,
            subband_search_offset,
            band_start,
            band_end,
            band_width,
            qbe,
            har_freq_est2,
            pos_max_hfe2,
        };
        gethar_noisegn(
            st,
            l_spectra,
            qsl,
            &sspectra_diff,
            qss,
            &mut l_xsynth_har,
            &noise_input,
            l_band_energy,
            &mut l_be_tonal,
            &mut qbe_l,
            &sspectra,
            &mut pul_res,
            &mut pk_sf,
        );

        gettonl_scalfact(
            &mut l_xsynth_har,
            qsl,
            l_spectra_ni,
            f_len_low,
            f_len_high,
            har_bands,
            bands,
            l_band_energy,
            qbe,
            band_start,
            band_end,
            p2a_flags,
            &l_be_tonal,
            qbe_l,
            &pk_sf,
            qss,
            &pul_res,
        );

        if flag_dis == 0 {
            st.prev_frm_hfe2 = 0;
        } else {
            st.prev_frm_hfe2 = har_freq_est2;
        }

        for k in first_hf_band..bands {
            for i in band_start[k as usize]..=band_end[k as usize] {
                l_spectra[i as usize] = l_xsynth_har[(i - f_len_low) as usize]; // QsL
            }
        }
    } else {
        let ss_min = spectrumsmooth_noiseton(
            l_spectra,
            l_spectra_ni,
            &mut sspectra,
            &mut sspectra_diff,
            &mut sspectra_ni,
            &mut qss,
            f_len_low,
            ni_seed,
        );

        // Get lag indices; the reference passes sspectra as the smoothed and the noise filled buffer
        get_swb_indices(
            &sspectra,
            &l_spectra[low..],
            qsl,
            n_bands,
            sb_width,
            lag_indices,
            f_len_low,
            &mut nbiggest,
            subband_offsets,
            &sspectra,
        );

        // Bitstream operations
        for k in 0..n_bands.max(0) as usize {
            if sub(p2a_flags[(first_hf_band as usize) + k], 1) == 0 {
                lag_indices[k] = 0;
                lag_gains[k] = 0;
                qlag_gains[k] = 15;
            } else {
                push_indice(
                    st,
                    IND_LAGINDICES,
                    lag_indices[k] as u16,
                    BITS_LAGINDICES_MODENORMAL_FX[k],
                );
            }
        }

        // convert_lagIndices_pls2smp_fx( lagIndices, nBands, lagIndices, ...) works in place
        let lag_indices_in = {
            let mut copy = [0i16; SUBBANDS];
            copy.copy_from_slice(&lag_indices[..SUBBANDS]);
            copy
        };
        convert_lag_indices_pls2smp(
            &lag_indices_in,
            n_bands,
            lag_indices,
            &sspectra,
            sb_width,
            f_len_low,
        );

        getlag_gains(
            &sspectra_ni,
            qss,
            &l_band_energy[first_hf_band as usize..],
            qbe,
            n_bands,
            sb_width,
            lag_indices,
            f_len_low,
            &mut lag_gains,
            &mut qlag_gains,
        );
        for gain in &mut lag_gains {
            *gain = crate::itu::basic_ops::mult_r(*gain, 29491); // lagGains[k]*0.9f
        }

        for k in 0..SUBBANDS {
            l_th_g[k] = l_deposit_l(0);
            if p2a_flags[first_hf_band as usize + k] == 0 {
                l_th_g[k] = l_shl(
                    l_mult(lag_gains[k], ss_min),
                    sub(qsl, add(add(qlag_gains[k], qss), 1)),
                ); // QlagGain+Qss -> QsL
            }
        }

        get_synthesized_spec_thin_out(
            &sspectra_ni,
            qss,
            &mut l_xsynth_har,
            qsl,
            n_bands,
            sb_width,
            lag_indices,
            &lag_gains,
            &qlag_gains,
            f_len_low,
        );

        // Level adjustment for the missing bands
        noiseinj_hf(
            &mut l_xsynth_har,
            qsl,
            &l_th_g,
            l_band_energy,
            qbe,
            &mut st.prev_en_sb,
            p2a_flags,
            bands,
            band_start,
            band_end,
            f_len_low,
            f_len_high,
        );

        for k in first_hf_band..bands {
            let range = band_start[k as usize]..=band_end[k as usize];
            if p2a_flags[k as usize] == 0 {
                for i in range {
                    l_spectra[i as usize] = l_xsynth_har[(i - f_len_low) as usize];
                    // Qob
                }
            } else {
                for i in range {
                    l_spectra[i as usize] = l_spectra_ni[i as usize];
                }
            }
        }
    }
}

/// What `swb_bwe_enc_lr_fx` takes besides the encoder state and the spectra.
pub struct SwbBweLrInput<'a> {
    /// `QsL`: Q value
    pub qsl: i16,
    /// `L_total_brate`: total bitrate for selecting the subband pattern
    pub l_total_brate: i32,
    /// `BANDS`: total number of subbands in a frame
    pub bands: i16,
    /// `band_start`
    pub band_start: &'a [i16],
    /// `band_end`
    pub band_end: &'a [i16],
    /// `Qbe`: Q value of the band energy
    pub qbe: i16,
    /// `p2a_flags`: HF tonal indicator
    pub p2a_flags: &'a [i16],
    /// `hqswb_clas`: HQ_NORMAL2 or HQ_HARMONIC mode
    pub hqswb_clas: i16,
    /// `lowlength`
    pub lowlength: i16,
    /// `highlength`
    pub highlength: i16,
    /// `har_bands`: number of LF harmonic bands
    pub har_bands: i16,
    /// `band_width`
    pub band_width: &'a [i16],
}

/// `swb_bwe_enc_lr_fx`: the low rate SWB BWE encoder. `l_m_core` is the low band synthesis,
/// `l_m_orig` the scaled original spectrum; `l_m` receives the high band synthesis with the low
/// band zeroed. `l_band_energy` / `l_y2_ni` are the band energies and the noise injected spectrum.
pub fn swb_bwe_enc_lr(
    st: &mut EncoderState,
    l_m_core: &[i32],
    l_m_orig: &[i32],
    l_m: &mut [i32],
    input: &SwbBweLrInput,
    l_band_energy: &[i32],
    l_y2_ni: &[i32],
    ni_seed: &mut i16,
) {
    let mut w_bands = [0i16; SUBBANDS];
    let mut lag_indices = [0i16; SUBBANDS];
    let mut n_bands: i16 = 0;
    let mut n_bands_search: i16 = 0;
    let mut swb_lowband: i16 = 0;
    let mut swb_highband: i16 = 0;
    let mut subband_search_offset: &'static [i16] = &SUBBAND_SEARCH_OFFSETS_13P2KBPS_HAR_FX;
    let mut subband_offsets: &'static [i16] = &SUBBAND_OFFSETS_SUB5_13P2KBPS_HAR_FX;

    hf_parinitiz(
        input.l_total_brate,
        input.hqswb_clas,
        input.lowlength,
        input.highlength,
        &mut w_bands,
        &mut subband_search_offset,
        &mut subband_offsets,
        &mut n_bands,
        &mut n_bands_search,
        &mut swb_lowband,
        &mut swb_highband,
    );
    let allband = add(swb_lowband, swb_highband);
    let (low, high) = (swb_lowband as usize, swb_highband as usize);

    // Prepare m[], low part from WB core, high part from 32k input
    copy32(l_m_core, l_m, swb_lowband);
    l_m[low..low + high].copy_from_slice(&l_m_orig[low..low + high]);

    let subbands = EncodeSwbSubbandsInput {
        qsl: input.qsl,
        f_len_low: swb_lowband,
        f_len_high: swb_highband,
        n_bands,
        n_bands_search,
        sb_width: &w_bands,
        subband_offsets,
        bands: input.bands,
        band_start: input.band_start,
        band_end: input.band_end,
        qbe: input.qbe,
        p2a_flags: input.p2a_flags,
        hqswb_clas: input.hqswb_clas,
        har_bands: input.har_bands,
        subband_search_offset,
        band_width: input.band_width,
    };
    encode_swb_subbands(
        st,
        l_m,
        &subbands,
        &mut lag_indices,
        l_band_energy,
        l_y2_ni,
        ni_seed,
    );

    // 0.0625 = 2028 (Q15), 0.125 = 4096, 0.25 = 8192, 0.5 = 16384
    let last = (allband - 1) as usize;
    l_m[last] = mult_32_16(l_m[last], 2028);
    l_m[last - 1] = mult_32_16(l_m[last - 1], 4096);
    l_m[last - 2] = mult_32_16(l_m[last - 2], 8192);
    l_m[last - 3] = mult_32_16(l_m[last - 3], 16384);

    // set low frequencies to zero
    for value in &mut l_m[..low] {
        *value = l_deposit_l(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_reports_the_saturation_of_the_reference_operator() {
        assert_eq!(l_mac_overflowing(0, 3, 4), (24, false));
        assert_eq!(l_mac_overflowing(i32::MAX - 5, 3, 4), (i32::MAX, true));
        assert_eq!(l_mac_overflowing(i32::MIN + 5, -3, 4), (i32::MIN, true));
    }

    #[test]
    fn a_silent_low_band_keeps_the_previous_lag() {
        // every candidate window has zero energy, so no correlation is ever found
        let in_buf = [1000i32; 8];
        let pred = [0i16; 16];
        let items = [GainItemFx {
            nmr_value: 0,
            gain_index: 2,
        }];
        let mut previous = 1i16;
        let best = get_subband_corr_index2_har(&in_buf, 8, &pred, 16, 2, &items, 1, &mut previous);
        assert_eq!(best, 1);
        assert_eq!(previous, 1);

        // without a previous lag the search starts over at 0
        let mut previous = -1i16;
        let best = get_subband_corr_index2_har(&in_buf, 8, &pred, 16, 2, &items, 1, &mut previous);
        assert_eq!(best, 0);
        assert_eq!(previous, 0);
    }

    #[test]
    fn the_harmonic_lag_search_finds_the_shifted_copy() {
        // the target is the low band shifted by one sample, with a single dominant component
        let mut pred = [0i16; 16];
        pred[3] = 8000;
        pred[4] = 1000;
        let mut in_buf = [0i32; 8];
        in_buf[2] = 8000 << 12;
        in_buf[3] = 1000 << 12;
        let items = [GainItemFx {
            nmr_value: 0,
            gain_index: 2,
        }];
        let mut previous = 0i16;
        let best = get_subband_corr_index2_har(&in_buf, 8, &pred, 16, 2, &items, 1, &mut previous);
        assert_eq!(best, 1);
        assert_eq!(previous, 1);
    }

    #[test]
    fn a_pulse_step_search_without_a_pulse_in_range_returns_zero() {
        // the smoothed spectrum is zero everywhere, so the search runs out of positions
        let in_buf = [0i32; 8];
        let zero = [0i16; 64];
        let items = [GainItemFx::default(); 1];
        let best =
            get_subband_corr_index2_pulsestep(&in_buf, &zero, &zero, 8, 4, &items, 1, 16, &zero);
        assert_eq!(best, 0);
    }
}
