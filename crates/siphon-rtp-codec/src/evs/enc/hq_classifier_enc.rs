//! TS 26.442 `lib_enc/hq_classifier_enc_fx.c`: the HQ class selector ([`hq_classifier_enc`]), the
//! peak-to-average classification of the high band of an HQ frame as harmonic or normal
//! ([`peak_avrg_ratio`], TS 26.445 §5.3.4.2.2.1) and the classification of harmonic low band
//! content for the harmonic VQ ([`hvq_classifier`], TS 26.445 §5.3.4.2.5).
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::evs::basop::l_extract_lc;
use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    ACELP_CORE, AMR_WB_CORE, HQ_24K40, HQ_32K, HQ_GEN_FB, HQ_GEN_SWB, HQ_HARMONIC, HQ_HVQ,
    HQ_NORMAL, HQ_TRANSIENT, HVQ_BW, HVQ_MAX_PEAKS_24K, HVQ_MAX_PEAKS_24K_CLAS, HVQ_MAX_PEAKS_32K,
    HVQ_MIN_PEAKS, HVQ_NF_GROUPS, HVQ_NF_WEIGHT1B, HVQ_NF_WEIGHT1_FX, HVQ_NF_WEIGHT2B,
    HVQ_NF_WEIGHT2_FX, HVQ_NSUB_24K, HVQ_NSUB_32K, HVQ_PA_FAC_FX, HVQ_PA_PEAKS_SHARP1,
    HVQ_PA_PEAKS_SHARP2, HVQ_PA_PEAKS_SHARP3, HVQ_PA_SHARP_THRES2_FX, HVQ_PA_SHARP_THRES3_FX,
    HVQ_PE_WEIGHT1B, HVQ_PE_WEIGHT1_FX, HVQ_PE_WEIGHT2B, HVQ_PE_WEIGHT2_FX, HVQ_SHARP_THRES_FX,
    HVQ_THRES_BIN_32K, IND_HQ_SWB_CLAS, INV_HVQ_BW, L_FRAME16K, L_FRAME32K, L_FRAME48K, NUMC_N,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::math_op::pow2;
use crate::evs::com::tools::{copy, maximum_32, set32};
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::HVQ_THR_ADJ_FX;
use crate::itu::basic_ops::{
    add, div_s, extract_h, l_abs, l_add, l_deposit_l, l_shl, l_shr, l_sub, mult, norm_l, shl, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::{lshr, mpy_32_16_ss};

/// `SHARP_DIST_THRES_FX`: 22.2 in Q6, the mean sharpness distance above which the HVQ is chosen.
const SHARP_DIST_THRES_FX: i16 = 1420;

/// `hq_classifier_enc_fx`: select the HQ class of the frame (`HQ_NORMAL`, `HQ_TRANSIENT`,
/// `HQ_HARMONIC`, `HQ_HVQ`, `HQ_GEN_SWB`, `HQ_GEN_FB`) from the spectrum `coefs` (Q12) and write it
/// (`IND_HQ_SWB_CLAS`). For the harmonic VQ the peaks (`npeaks`, `peaks`) and the noise-fill and
/// peak gains are found as well. Returns the bits consumed.
pub fn hq_classifier_enc(
    st: &mut EncoderState,
    length: i16,
    coefs: &[i32],
    is_transient: i16,
    npeaks: &mut i16,
    peaks: &mut [i16],
    pe_gains: &mut [i32],
    nf_gains: &mut [i32],
    hqswb_clas: &mut i16,
) -> i16 {
    *hqswb_clas = HQ_NORMAL;
    if sub(is_transient, 1) == 0 {
        *hqswb_clas = HQ_TRANSIENT;
    }

    // classification and limit bandwidth for bit allocation
    if sub(length, L_FRAME32K) == 0
        && sub(is_transient, 1) != 0
        && l_sub(st.core_brate, i32::from(HQ_32K)) <= 0
        && sub(st.bwidth, st.last_bwidth) == 0
    {
        // Detect HQ_HARMONIC mode
        *hqswb_clas = peak_avrg_ratio(
            st.total_brate,
            coefs,
            NUMC_N + 96,
            &mut st.mode_count,
            &mut st.mode_count1,
            12,
        );

        // Detect harmonic VQ mode HQ_HVQ
        hvq_classifier(
            coefs,
            &mut st.prev_npeaks,
            &mut st.prev_peaks,
            hqswb_clas,
            npeaks,
            peaks,
            st.core_brate,
            st.last_core,
            nf_gains,
            &mut st.hvq_hangover,
            pe_gains,
        );
    }

    if sub(length, L_FRAME48K) == 0
        && sub(is_transient, 1) != 0
        && l_sub(st.core_brate, i32::from(HQ_32K)) <= 0
        && sub(st.bwidth, st.last_bwidth) == 0
    {
        // Detect HQ_HARMONIC mode
        *hqswb_clas = peak_avrg_ratio(
            st.total_brate,
            coefs,
            NUMC_N + 96,
            &mut st.mode_count,
            &mut st.mode_count1,
            12,
        );
        // Detect harmonic VQ mode HQ_HVQ
        hvq_classifier(
            coefs,
            &mut st.prev_npeaks,
            &mut st.prev_peaks,
            hqswb_clas,
            npeaks,
            peaks,
            st.core_brate,
            st.last_core,
            nf_gains,
            &mut st.hvq_hangover,
            pe_gains,
        );
    }

    if sub(length, L_FRAME48K) == 0
        && l_sub(st.core_brate, i32::from(HQ_32K)) <= 0
        && sub(*hqswb_clas, HQ_NORMAL) == 0
    {
        *hqswb_clas = HQ_GEN_FB;
    }

    let bits: i16 = if sub(length, L_FRAME32K) >= 0 && l_sub(st.core_brate, i32::from(HQ_32K)) <= 0
    {
        2
    } else {
        1
    };

    if sub(length, L_FRAME48K) == 0 && l_sub(st.core_brate, i32::from(HQ_32K)) <= 0 {
        if sub(*hqswb_clas, HQ_GEN_SWB) >= 0 {
            // the class is HQ_GEN_FB here: the index is relative to it
            push_indice(st, IND_HQ_SWB_CLAS, (*hqswb_clas - 5) as u16, bits);
        } else {
            push_indice(st, IND_HQ_SWB_CLAS, *hqswb_clas as u16, bits);
        }
    } else {
        push_indice(st, IND_HQ_SWB_CLAS, *hqswb_clas as u16, bits);
    }

    if sub(*hqswb_clas, HQ_NORMAL) == 0
        && sub(length, L_FRAME32K) == 0
        && l_sub(st.core_brate, i32::from(HQ_32K)) <= 0
    {
        *hqswb_clas = HQ_GEN_SWB;
    }

    bits
}

/// `peak_avrg_ratio_fx`: classify `input_hi` (coefficients `96..length`, Q`q_coeff`) as
/// [`HQ_HARMONIC`] or [`HQ_NORMAL`] from the peak to mean ratio of fourteen 32 coefficient
/// groups, with the hangover counters `mode_count` (harmonic) and `mode_count1` (normal).
/// `length` must reach 544, the end of the last group (the reference reads uninitialised memory
/// below that; here it reads 0).
pub fn peak_avrg_ratio(
    total_brate: i32,
    input_hi: &[i32],
    length: i16,
    mode_count: &mut i16,
    mode_count1: &mut i16,
    q_coeff: i16,
) -> i16 {
    let mut input_abs = [0i32; L_FRAME32K as usize];

    for i in 96..length.max(0) as usize {
        input_abs[i] = l_abs(input_hi[i]);
    }

    let mut hqswb_clas = HQ_NORMAL;
    let peak_th = l_shl(10, sub(q_coeff, 5)); // 5 is safe shift

    let mut k: i16 = 0;
    let mut k1: i16 = 0;
    let mut q = 96usize; // q used for indexing

    for i in 3..17i16 {
        let mut peak = l_deposit_l(0);
        let mut mean = l_deposit_l(1);

        for _ in 0..32 {
            input_abs[q] = l_shr(input_abs[q], 5); // Q_coeff-5
            mean = l_add(mean, input_abs[q]); // Q_coeff-5
            if l_sub(input_abs[q], peak) > 0 {
                peak = input_abs[q]; // Q_coeff-5
            }
            q += 1;
        }

        if sub(i, 8) < 0 {
            if l_sub(peak, mult_32_16(mean, 4608)) > 0 {
                // Q15 0.140625
                k = add(k, 1);
            }
        } else if l_sub(peak, mult_32_16(mean, 3686)) > 0 // Q15 0.1125
            && l_sub(peak, peak_th) > 0
        {
            // Q27 10
            k1 = add(k1, 1);
        }
    }

    if sub(add(k, k1), 10) >= 0 && sub(k1, 5) > 0 {
        if sub(*mode_count, 8) < 0 {
            *mode_count = add(*mode_count, 1);
        }
        if *mode_count1 > 0 {
            *mode_count1 = sub(*mode_count1, 1);
        }
    } else {
        if sub(*mode_count1, 8) < 0 {
            *mode_count1 = add(*mode_count1, 1);
        }
        if *mode_count > 0 {
            *mode_count = sub(*mode_count, 1);
        }
    }

    if (sub(add(k, k1), 5) >= 0 && sub(k1, 2) > 0 && l_sub(total_brate, i32::from(HQ_24K40)) == 0)
        || (((sub(add(k, k1), 10) >= 0 && sub(k1, 5) > 0) || sub(*mode_count, 5) >= 0)
            && sub(*mode_count1, 5) < 0)
    {
        hqswb_clas = HQ_HARMONIC;
    }

    hqswb_clas
}

/// The per band results of the HVQ classifier's first pass.
struct HvqBandAnalysis {
    /// `L_nf_mean`: mean noise floor of each band (Q12)
    nf_mean: [i32; HVQ_NSUB_32K as usize],
    /// `L_pe_mean`: mean peak level of each band (Q12)
    pe_mean: [i32; HVQ_NSUB_32K as usize],
    /// `sharp`: peak to noise floor ratio of each band (Q6)
    sharp: [i16; HVQ_NSUB_32K as usize],
    num_sharp_bands: i16,
    sharp_dist: i16,
}

/// `hvq_classifier_fx`, find peak threshold: follow the noise floor and the peak level through the
/// `nsub` bands of `l_input_abs`, write each band's peak threshold (Q12) to `l_thr` and measure the
/// sharpness of the bands.
fn hvq_classifier_bands(l_input_abs: &[i32], nsub: i16, l_thr: &mut [i32]) -> HvqBandAnalysis {
    let mut analysis = HvqBandAnalysis {
        nf_mean: [0; HVQ_NSUB_32K as usize],
        pe_mean: [0; HVQ_NSUB_32K as usize],
        sharp: [0; HVQ_NSUB_32K as usize],
        num_sharp_bands: 0,
        sharp_dist: 0,
    };
    let mut l_nf: i32 = 3_276_800; // 800 in Q12
    let mut l_pe: i32 = 3_276_800; // 800 in Q12
    let mut k: i16 = 0;
    let mut q: usize = 0;

    for i in 0..nsub.max(0) as usize {
        let mut l_peak: i32 = 0;
        analysis.nf_mean[i] = 0;
        analysis.pe_mean[i] = 0;
        for _ in 0..HVQ_BW {
            let l_d = l_input_abs[q];
            if l_sub(l_d, l_nf) > 0 {
                // nf = HVQ_NF_WEIGHT1 * nf + (1 - HVQ_NF_WEIGHT1) * d;
                let (l_tmp, _) = mpy_32_16_ss(l_d, HVQ_NF_WEIGHT1B); // 12+15-15=12
                l_nf = mpy_32_16_ss(l_nf, HVQ_NF_WEIGHT1_FX).0; // 12+15-15=12
                l_nf = l_add(l_nf, l_tmp); // Q12
            } else {
                // nf = HVQ_NF_WEIGHT2 * nf + (1 - HVQ_NF_WEIGHT2) * d;
                let (l_tmp, _) = mpy_32_16_ss(l_d, HVQ_NF_WEIGHT2B);
                l_nf = mpy_32_16_ss(l_nf, HVQ_NF_WEIGHT2_FX).0;
                l_nf = l_add(l_nf, l_tmp);
            }

            if l_sub(l_d, l_pe) > 0 {
                // pe = HVQ_PE_WEIGHT1 * pe + (1 - HVQ_PE_WEIGHT1) * d;
                let (l_tmp, _) = mpy_32_16_ss(l_d, HVQ_PE_WEIGHT1B);
                l_pe = mpy_32_16_ss(l_pe, HVQ_PE_WEIGHT1_FX).0;
                l_pe = l_add(l_pe, l_tmp);
            } else {
                // pe = HVQ_PE_WEIGHT2 * pe + (1 - HVQ_PE_WEIGHT2) * d;
                let (l_tmp, _) = mpy_32_16_ss(l_d, HVQ_PE_WEIGHT2B);
                l_pe = mpy_32_16_ss(l_pe, HVQ_PE_WEIGHT2_FX).0;
                l_pe = l_add(l_pe, l_tmp);
            }

            analysis.nf_mean[i] = l_add(analysis.nf_mean[i], l_nf);
            analysis.pe_mean[i] = l_add(analysis.pe_mean[i], l_pe);

            if l_sub(l_d, l_peak) > 0 {
                l_peak = l_add(l_d, 0);
            }

            q += 1;
        }
        analysis.nf_mean[i] = l_shr(analysis.nf_mean[i], 5); // Divide by 32 (HVQ_BW)
        analysis.pe_mean[i] = l_shr(analysis.pe_mean[i], 5); // Divide by 32 (HVQ_BW)

        // thr_tmp = (float)pow( pe_mean[i]/nf_mean[i], HVQ_THR_POW ) * nf_mean[i];
        let exp1 = norm_l(analysis.nf_mean[i]);
        let nf_mean_norm = extract_h(l_shl(analysis.nf_mean[i], exp1)); // 12+s-16=s-4
        let inv_nf_mean = if nf_mean_norm == 0 {
            0
        } else {
            div_s(1 << 14, nf_mean_norm) // 15+14-s+4=33-s
        };
        let (l_tmp, _) = mpy_32_16_ss(analysis.pe_mean[i], inv_nf_mean); // 12+33-s-15=30-s

        let mut exp2 = norm_l(l_tmp);
        let tmp = log2_norm_lc(l_shl(l_tmp, exp2)); // Q15
        exp2 = exp1.wrapping_sub(exp2); // Q0
        let l_tmp = mpy_32_16(exp2, tmp, 32767); // 1 in Q15. Q16
        let (l_tmp, _) = mpy_32_16_ss(l_tmp, 28836); // 16+15-15=16
        let (tmp, frac) = l_extract_lc(l_tmp); // Q15 and Q0
        let l_tmp = pow2(14, frac); // Q14
        let l_tmp = l_shl(l_tmp, tmp); // Q14

        let (l_tmp, lsb) = mpy_32_16_ss(l_tmp, nf_mean_norm); // 14+s-4-15=s-5
        let shift = sub(17, exp1); // 16-(s-5)=17-s
        let mut l_thr_tmp = l_shl(l_tmp, shift); // Q16
                                                 // `lsb` is a UWord16 passed to `lshr`'s Word16 parameter: reinterpreted, then shifted
                                                 // logically.
        l_thr_tmp = l_add(l_thr_tmp, i32::from(lshr(lsb as i16, sub(16, shift)))); // Q16

        set32(&mut l_thr[k as usize..], l_thr_tmp, HVQ_BW);
        k = add(k, HVQ_BW);

        // sharp[i] = peak/nf_mean[i];
        let (l_tmp, _) = mpy_32_16_ss(l_peak, inv_nf_mean); // 12+33-s-15=30-s
        let shift = sub(exp1, 8);
        analysis.sharp[i] = extract_h(l_shl(l_tmp, shift)); // 30-s+s-8-16 -> Q6

        // sharp_dist += (sharp[i]-HVQ_SHARP_THRES);
        analysis.sharp_dist = add(
            analysis.sharp_dist,
            sub(analysis.sharp[i], HVQ_SHARP_THRES_FX),
        );

        if sub(analysis.sharp[i], HVQ_SHARP_THRES_FX) > 0 {
            analysis.num_sharp_bands = add(analysis.num_sharp_bands, 1);
        }
    }
    analysis
}

/// `hvq_classifier_fx`, noise floor gains and peak allocation: add the band means into the
/// `HVQ_NF_GROUPS` gain groups (`nf_gains`, `pe_gains`) and give each band the number of peaks it
/// may hold (`avail_peaks`), fewer where it lies below the noise floor of its group and is flat.
fn hvq_classifier_gains(
    analysis: &HvqBandAnalysis,
    nsub: i16,
    inv_nsub: i16,
    inv_gains_nsub: i16,
    nf_gains: &mut [i32],
    pe_gains: &mut [i32],
    avail_peaks: &mut [i16],
) {
    // Estimate noise floor gains
    let offset = (nsub & 1) as usize;
    for i in 0..(nsub & !1) {
        // (2*i+1)/nsub
        let idx = mult(add(shl(i, 1), 1), add(inv_nsub, 1)) as usize; // 0+15-15 = 0
        nf_gains[idx] = l_add(nf_gains[idx], analysis.nf_mean[i as usize + offset]);
        pe_gains[idx] = l_add(pe_gains[idx], analysis.pe_mean[i as usize + offset]);
    }

    for i in 0..HVQ_NF_GROUPS as usize {
        nf_gains[i] = mpy_32_16_ss(nf_gains[i], inv_gains_nsub).0; // 12+15-15=12
        pe_gains[i] = mpy_32_16_ss(pe_gains[i], inv_gains_nsub).0; // 12+15-15=12
    }

    // Allocate available peaks
    for i in 0..nsub.max(0) {
        let band = i as usize;
        avail_peaks[band] = HVQ_PA_PEAKS_SHARP1;
        let idx = mult(add(shl(i, 1), 1), add(inv_nsub, 1)) as usize; // 0+15-15 = 0
        let (l_tmp, _) = mpy_32_16_ss(nf_gains[idx], HVQ_PA_FAC_FX); // 12+15-15 -> Q12
        if l_sub(analysis.nf_mean[band], l_tmp) < 0 {
            if sub(analysis.sharp[band], HVQ_PA_SHARP_THRES3_FX) < 0 {
                avail_peaks[band] = HVQ_PA_PEAKS_SHARP3;
            } else if sub(analysis.sharp[band], HVQ_PA_SHARP_THRES2_FX) < 0 {
                avail_peaks[band] = HVQ_PA_PEAKS_SHARP2;
            }
        }
    }
}

/// `hvq_classifier_fx`, find peaks: the largest remaining candidate above its threshold `l_thr`
/// (Q12) is taken as a peak while its band still has peaks to give, and its neighbours are removed.
/// `l_input_abs` (`n` bins) is consumed. Returns the number of peaks, written to `peaks`.
fn hvq_classifier_find_peaks(
    l_input_abs: &mut [i32],
    l_thr: &mut [i32],
    avail_peaks: &mut [i16],
    prev_npeaks: i16,
    prev_peaks: &[i16],
    n: i16,
    peak_th: i16,
    peaks: &mut [i16],
) -> i16 {
    let mut peak_cand_idx = [0i16; HVQ_THRES_BIN_32K as usize];

    // Adjust threshold around previous peaks
    for &previous in &prev_peaks[..prev_npeaks.max(0) as usize] {
        let j = sub(previous, 2);
        let k = add(previous, 2);
        // A previous peak lies at 2 or above (the first two bins are never candidates) and 2 below
        // the end of the band.
        for (q, &p_adj) in (j..k).zip(HVQ_THR_ADJ_FX.iter()) {
            let q = q as usize;
            l_thr[q] = mpy_32_16_ss(l_thr[q], p_adj).0; // 12+15-15=12
        }
    }

    let mut num_peak_cands: i16 = 0;

    // Remove everything below threshold for peak search
    let last = n as usize;
    l_input_abs[0] = l_deposit_l(0);
    l_input_abs[1] = l_deposit_l(0);
    l_input_abs[last - 2] = l_deposit_l(0);
    l_input_abs[last - 1] = l_deposit_l(0);
    for i in 0..sub(n, 2) {
        let bin = i as usize;
        if l_sub(l_input_abs[bin], l_thr[bin]) < 0 {
            l_input_abs[bin] = l_deposit_l(0);
        } else {
            l_input_abs[num_peak_cands as usize] = l_input_abs[bin];
            peak_cand_idx[num_peak_cands as usize] = i;
            num_peak_cands = add(num_peak_cands, 1);
        }
    }

    // Find peaks
    let mut l_m: i32 = 0;
    let mut pindx = maximum_32(l_input_abs, num_peak_cands, &mut l_m);
    let mut i: i16 = 0;

    while l_m > 0 && sub(i, peak_th + 1) < 0 {
        let candidate = peak_cand_idx[pindx as usize];
        let idx = mult(candidate, INV_HVQ_BW) as usize; // 0+15-15=0
        if avail_peaks[idx] > 0 {
            peaks[i as usize] = candidate;
            i += 1;
            avail_peaks[idx] -= 1;
        }

        let mut j = sub(pindx, 2);
        let mut k = add(pindx, 2);
        if j < 0 {
            j = 0;
        }
        let tmp = sub(num_peak_cands, 1);
        if sub(k, tmp) > 0 {
            k = tmp;
        }

        let mut low = sub(candidate, 2);
        let mut high = add(candidate, 2);
        if low < 0 {
            low = 0;
        }
        let tmp = sub(n, 1);
        if sub(high, tmp) > 0 {
            high = tmp;
        }

        for q in j..=pindx {
            let q = q as usize;
            if sub(peak_cand_idx[q], low) >= 0 {
                peak_cand_idx[q] = 0;
                l_input_abs[q] = 0;
            }
        }

        for q in pindx + 1..=k {
            let q = q as usize;
            if sub(peak_cand_idx[q], high) <= 0 {
                peak_cand_idx[q] = 0;
                l_input_abs[q] = 0;
            }
        }

        pindx = maximum_32(l_input_abs, num_peak_cands, &mut l_m);
    }
    i
}

/// `hvq_classifier_fx`: decide whether the harmonic low band `input` (Q12) is coded with the
/// harmonic VQ. When the class so far is `HQ_HARMONIC` (and the last core was not ACELP), find the
/// noise floor and peak levels, the sharpness of the bands and the peaks; `*hqswb_clas` becomes
/// `HQ_HVQ` when enough sharp peaks are found (with a hangover in `hvq_hangover`). `nf_gains` /
/// `pe_gains` (`HVQ_NF_GROUPS` entries, zeroed by the caller) receive the noise floor and peak
/// gains (Q12).
pub fn hvq_classifier(
    input: &[i32],
    prev_npeaks: &mut i16,
    prev_peaks: &mut [i16],
    hqswb_clas: &mut i16,
    npeaks: &mut i16,
    peaks: &mut [i16],
    core_brate: i32,
    last_core: i16,
    nf_gains: &mut [i32],
    hvq_hangover: &mut i16,
    pe_gains: &mut [i32],
) {
    let mut l_input_abs = [0i32; L_FRAME32K as usize];
    let mut l_thr = [0i32; L_FRAME16K as usize];
    let mut avail_peaks = [0i16; HVQ_NSUB_32K as usize];
    set32(&mut l_thr, 0, L_FRAME16K);

    let (nsub, inv_nsub, inv_gains_nsub, peak_th, max_peaks): (i16, i16, i16, i16, i16) =
        if l_sub(core_brate, i32::from(HQ_24K40)) == 0 {
            // 1/7 and 1/3 in Q15
            (
                HVQ_NSUB_24K,
                4681,
                10923,
                HVQ_MAX_PEAKS_24K_CLAS,
                HVQ_MAX_PEAKS_24K,
            )
        } else {
            // 1/10 and 1/5 in Q15
            (
                HVQ_NSUB_32K,
                3277,
                6554,
                HVQ_MAX_PEAKS_32K,
                HVQ_MAX_PEAKS_32K,
            )
        };

    let n = shl(nsub, 5); // Mult by 32 (HVQ_BW)

    if sub(*hqswb_clas, HQ_HARMONIC) != 0
        || last_core == ACELP_CORE
        || sub(last_core, AMR_WB_CORE) == 0
    {
        *prev_npeaks = 0;
        *hvq_hangover = 0;
        return;
    }

    for (abs, &value) in l_input_abs.iter_mut().zip(input).take(n as usize) {
        *abs = l_abs(value);
    }

    *npeaks = 0;
    let analysis = hvq_classifier_bands(&l_input_abs, nsub, &mut l_thr);
    hvq_classifier_gains(
        &analysis,
        nsub,
        inv_nsub,
        inv_gains_nsub,
        nf_gains,
        pe_gains,
        &mut avail_peaks,
    );
    *npeaks = hvq_classifier_find_peaks(
        &mut l_input_abs,
        &mut l_thr,
        &mut avail_peaks,
        *prev_npeaks,
        prev_peaks,
        n,
        peak_th,
        peaks,
    );

    let mut sharp_dist = analysis.sharp_dist;
    if sub(*npeaks, HVQ_MIN_PEAKS) > 0 {
        if sub(analysis.num_sharp_bands, sub(nsub, 3)) > 0 && sub(*npeaks, peak_th) <= 0 {
            sharp_dist = mult(sharp_dist, inv_nsub); // x+15-15=x
            if sub(sharp_dist, SHARP_DIST_THRES_FX) <= 0 && *hvq_hangover < 0 {
                *hvq_hangover = add(*hvq_hangover, 1);
            } else {
                *hqswb_clas = HQ_HVQ;
                *hvq_hangover = 2;
            }

            // update memory
            *prev_npeaks = *npeaks;
            copy(peaks, prev_peaks, *npeaks);
        } else if *hvq_hangover > 0 {
            *hqswb_clas = HQ_HVQ;
            *hvq_hangover = sub(*hvq_hangover, 1);
        } else {
            *hvq_hangover = -1;
        }
    } else {
        // Zero peaks, likely silence input.
        *hvq_hangover = -1;
    }

    *npeaks = (*npeaks).min(max_peaks);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spectrum(peaky: bool) -> [i32; 640] {
        let mut spectrum = [1000i32; 640];
        if peaky {
            for group in 0..14 {
                spectrum[96 + group * 32 + 5] = 4_000_000;
            }
        }
        spectrum
    }

    #[test]
    fn a_flat_spectrum_is_normal_and_counts_up_the_normal_hangover() {
        let (mut count, mut count1) = (3i16, 0i16);
        let class = peak_avrg_ratio(13200, &spectrum(false), 544, &mut count, &mut count1, 12);
        assert_eq!(class, HQ_NORMAL);
        assert_eq!((count, count1), (2, 1));
    }

    #[test]
    fn a_peaky_spectrum_is_harmonic_and_counts_up_the_harmonic_hangover() {
        let (mut count, mut count1) = (0i16, 2i16);
        let class = peak_avrg_ratio(13200, &spectrum(true), 544, &mut count, &mut count1, 12);
        assert_eq!(class, HQ_HARMONIC);
        assert_eq!((count, count1), (1, 1));
    }

    #[test]
    fn the_counters_saturate_at_eight() {
        let (mut count, mut count1) = (8i16, 0i16);
        let _ = peak_avrg_ratio(13200, &spectrum(true), 544, &mut count, &mut count1, 12);
        assert_eq!(count, 8);
        let (mut count, mut count1) = (0i16, 8i16);
        let _ = peak_avrg_ratio(13200, &spectrum(false), 544, &mut count, &mut count1, 12);
        assert_eq!(count1, 8);
    }

    #[test]
    fn the_hangover_alone_selects_harmonic() {
        let (mut count, mut count1) = (6i16, 0i16);
        let class = peak_avrg_ratio(13200, &spectrum(false), 544, &mut count, &mut count1, 12);
        assert_eq!(class, HQ_HARMONIC);
        assert_eq!((count, count1), (5, 1));
    }
}
