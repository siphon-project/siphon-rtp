//! TS 26.442 `lib_enc/peak_vq_enc_fx.c`: vector quantisation of the MDCT peaks of the harmonic VQ
//! (TS 26.445 §5.3.4.2.5): the peak gains, the peak shapes, the peak positions and signs, and the
//! PVQ of the remaining bands.
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::evs::cnst::{
    FLAGN_BITS, GAIN0_BITS, GAINI_BITS, HQ_24K40, HQ_CORE, HUFCODE, HVQ_CB_SIZE, HVQ_CP_DELTA,
    HVQ_CP_HUFF_MAX, HVQ_CP_HUFF_OFFSET, HVQ_CP_L1_LEN, HVQ_CP_L2_MAX, HVQ_CP_MAP_IDX_LEN,
    HVQ_CP_MAP_LEN, HVQ_CP_SPARSE, HVQ_MAX_PEAKS_24K, HVQ_MAX_PEAKS_32K, HVQ_NF_GROUPS,
    HVQ_NUM_CLASS, HVQ_NUM_SFM_24K, HVQ_PVQ_BUF_LEN, HVQ_PVQ_GAIN_BITS, HVQ_THRES_BIN_24K,
    HVQ_THRES_BIN_32K, IND_FLAGN, IND_HVQ_NF_GAIN, IND_HVQ_PEAKS, IND_HVQ_PVQ_GAIN, IND_NUM_PEAKS,
    IND_PG_IDX, IND_POS_IDX, MAX_PVQ_BANDS, NB_SFM, NB_SFM_MAX, NOHUFCODE, RANDOM_INITSEED,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::hq_tools::hvq_concat_bands;
use crate::evs::com::hvq_pvq_bitalloc::hvq_pvq_bitalloc;
use crate::evs::com::logqnorm::logqnorm;
use crate::evs::com::low_rate_band_att::fine_gain_pred;
use crate::evs::com::math_op::i_mult2;
use crate::evs::com::tools::{floating_point_add, random, ratio, set16, w_vquant};
use crate::evs::enc::diffcod::diffcod;
use crate::evs::enc::normalizecoefs::normalizecoefs;
use crate::evs::enc::pvq_core_enc::pvq_encode_frame;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    BAND_START_HARM, DICN_FX, DICN_PG_FX, HVQ_CB_SEARCH_OVERLAP24K, HVQ_CB_SEARCH_OVERLAP32K,
    HVQ_CLASS_C_FX, HVQ_CP_HUFF_LEN, HVQ_CP_HUFF_VAL, HVQ_CP_LAYER1_MAP5, HVQ_INDEX_MAPPING_FX,
    HVQ_PEAK_CB_FX, PGAIN_HUFFNORM_FX, PGAIN_HUFFSIZN,
};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, l_abs, l_add, l_mult, l_negate, l_shl, l_shr, l_sub, negate,
    norm_l, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mult0, mpy_32_16_ss, mpy_32_32_ss};

/// `HVQ_MAX_PEAKS` (`HVQ_MAX_PEAKS_32k + 1`): the length of the peak index buffers.
const HVQ_MAX_PEAKS: usize = HVQ_MAX_PEAKS_32K as usize + 1;
/// The peak gain buffers of the reference hold `HVQ_MAX_PEAKS_32k` entries.
const PEAK_GAINS_LEN: usize = HVQ_MAX_PEAKS_32K as usize;

/// What the quantisation of the peak gains leaves for the later stages.
struct PeakGainCoding {
    /// `pgain_q`: the quantised peak gains (Q12)
    pgain_q: [i32; PEAK_GAINS_LEN],
    /// the bits the gains took
    bits: i16,
    /// `manE_peak`: mantissa of the total peak energy
    man_e_peak: i32,
    /// `expE_peak`: exponent of the total peak energy
    exp_e_peak: i16,
}

/// `peak_vq_enc_fx`: encode the `vq_peaks` peaks of the harmonic spectrum `coefs` (Q12), their
/// positions `vq_peak_idx` (rewritten in ascending order of position), the noise floor gains
/// `nf_gains` (Q12, quantised in place) and, with the bits that remain of the `num_bits`, the
/// bands of the PVQ (`R` is marked for the selected high band). `coefs_out` (Q12, zeroed by the
/// caller) receives the encoded spectrum. Returns the bits used.
pub fn peak_vq_enc(
    st: &mut EncoderState,
    coefs: &[i32],
    coefs_out: &mut [i32],
    brate: i32,
    num_bits: i16,
    vq_peaks: i16,
    ynrm: &[i16],
    r: &mut [i16],
    vq_peak_idx: &mut [i16],
    nf_gains: &mut [i32],
) -> i16 {
    let mut peak_gains = [0i32; PEAK_GAINS_LEN];
    let mut pos_vec = [0i16; HVQ_THRES_BIN_32K as usize];
    let mut vq_cb_idx: i16 = 0;
    let mut bits: i16 = 0;
    let mut nf_seed: i16 = RANDOM_INITSEED;

    // Set bit-rate dependent variables
    let (max_peaks, bin_th, bin_th2): (i16, i16, i16) = if brate == i32::from(HQ_24K40) {
        (
            HVQ_MAX_PEAKS_24K,
            HVQ_THRES_BIN_24K,
            HVQ_THRES_BIN_24K / HVQ_NF_GROUPS,
        )
    } else {
        (
            HVQ_MAX_PEAKS_32K,
            HVQ_THRES_BIN_32K,
            HVQ_THRES_BIN_32K / HVQ_NF_GROUPS,
        )
    };

    set16(&mut pos_vec, 0, bin_th);

    // Quantize noise floor gains
    for gain in nf_gains.iter_mut().take(HVQ_NF_GROUPS as usize) {
        let indx = logqnorm(std::slice::from_ref(gain), 12, 32, 1, 0);

        // De-quantization
        let acc = l_add(DICN_FX[indx as usize], 0); // Q14
        *gain = l_shr(acc, 1 + 2); // nf_gains in Q12. dicn_fx is in Q14. Need extra shift +2.
        push_indice(st, IND_HVQ_NF_GAIN, indx as u16, 5);
        bits = add(bits, 5);
    }

    // Signal number of peaks
    let i = sub(max_peaks, vq_peaks);
    push_indice(st, IND_NUM_PEAKS, i as u16, 5);
    bits = add(bits, 5);

    // Identify position of first peak and arrange peak gains by position. (The reference also
    // finds the lowest peak bin, `low_peak_bin`, which nothing reads.)
    for &indx in &vq_peak_idx[..vq_peaks.max(0) as usize] {
        // Store the sign information.
        pos_vec[indx as usize] = if coefs[indx as usize] < 0 { -1 } else { 1 };
    }

    let mut peak = 0usize;
    for i in 0..bin_th as usize {
        if pos_vec[i] != 0 {
            peak_gains[peak] = l_abs(coefs[i]); // in Q12
            vq_peak_idx[peak] = i as i16;
            peak += 1;
        }
    }

    let gain_coding = peak_vq_enc_gains(st, &peak_gains, vq_peaks);
    bits = add(bits, gain_coding.bits);

    // Add sign for peak shape normalization
    for i in 0..vq_peaks.max(0) as usize {
        let indx = vq_peak_idx[i] as usize;
        peak_gains[i] = gain_coding.pgain_q[i]; // Q12
        if pos_vec[indx] < 0 {
            peak_gains[i] = l_negate(peak_gains[i]); // Q12
        }
    }

    // Quantize peak shapes. The peaks lie at 2 or above (`hvq_classifier_fx` never takes bin 0 or
    // 1), so `vq_peak_idx - 2` is not negative.
    let vq_peaks_minus_1 = sub(vq_peaks, 1);
    let mut i = 0usize;
    while (i as i16) < vq_peaks_minus_1 {
        let num_overlap_bins = sub(5, sub(vq_peak_idx[i + 1], vq_peak_idx[i]));
        let indx = sub(vq_peak_idx[i], 2).max(0) as usize;
        quant_peaks(
            st,
            &coefs[indx..],
            &mut coefs_out[indx..],
            &peak_gains,
            i,
            &mut vq_cb_idx,
            num_overlap_bins,
            brate,
            vq_peaks,
        );
        push_indice(st, IND_HVQ_PEAKS, vq_cb_idx as u16, 8);
        bits = add(bits, 9);
        i += 1;
    }

    let indx = sub(vq_peak_idx[i], 2).max(0) as usize;
    quant_peaks(
        st,
        &coefs[indx..],
        &mut coefs_out[indx..],
        &peak_gains,
        i,
        &mut vq_cb_idx,
        0,
        brate,
        vq_peaks,
    );
    push_indice(st, IND_HVQ_PEAKS, vq_cb_idx as u16, 8);
    bits = add(bits, 9);

    // Quantize peak positions and sign with HVQ
    let pos_bits = hvq_code_pos(st, &pos_vec, bin_th, vq_peaks);

    bits = add(bits, pos_bits);
    let bit_budget = sub(num_bits, bits);

    let pvq_bits = peak_vq_enc_pvq(
        st,
        coefs,
        coefs_out,
        brate,
        bit_budget,
        ynrm,
        r,
        gain_coding.man_e_peak,
        gain_coding.exp_e_peak,
    );
    bits = add(bits, pvq_bits);

    // Noise fill unqantized coeffs with one gain per group
    let mut at = 0usize;
    for gain in nf_gains.iter().take(HVQ_NF_GROUPS as usize) {
        for _ in 0..bin_th2 {
            if coefs_out[at] == 0 {
                let white_noise = random(&mut nf_seed); // Q15
                                                        // nf_gains in Q12. *pCoefsOut in Q12
                coefs_out[at] = mpy_32_16_ss(*gain, white_noise).0;
            }
            at += 1;
        }
    }

    bits
}

/// `peak_vq_enc_fx`, quantisation of the peak gains: the log quantiser, the differential code with
/// its Huffman or plain coding, and the accumulated peak energy as a floating point value.
fn peak_vq_enc_gains(st: &mut EncoderState, peak_gains: &[i32], vq_peaks: i16) -> PeakGainCoding {
    let mut pgain_cb_idx = [0i16; HVQ_MAX_PEAKS];
    let mut pgain_difidx = [0i16; HVQ_MAX_PEAKS];
    let mut coding = PeakGainCoding {
        pgain_q: [0; PEAK_GAINS_LEN],
        bits: 0,
        man_e_peak: 0,
        exp_e_peak: 32,
    };
    let peaks = vq_peaks.max(0) as usize;

    // Scale down peak gains: divided by 4 is equivalent to consider peak_gains to be in Q14 from
    // Q12. No physical bit shift is actually required.

    // Quantize peak gains
    pgain_cb_idx[0] = logqnorm(peak_gains, 14, 32, 1, 1);
    let vq_peaks_minus_1 = sub(vq_peaks, 1);
    for i in 0..vq_peaks_minus_1.max(0) as usize {
        pgain_cb_idx[i + 1] = logqnorm(&peak_gains[i + 1..], 14, 45, 1, 1);
    }

    // Code quantized peak gain indices and also scale up peak gains.
    diffcod(vq_peaks, &mut pgain_cb_idx, &mut pgain_difidx[1..]);
    // Accumulate peak energy.
    for i in 0..peaks {
        let indx = pgain_cb_idx[i];
        // Scale up peak gains
        coding.pgain_q[i] = l_shl(DICN_PG_FX[indx as usize], 2); // pgain_q in Q12
                                                                 // Use floating point operation to deal with wide dynamic range. 32-bit mantissa is used
                                                                 // here. It should be even more accurate than the floating-point reference code with
                                                                 // 24-bit mantissa!
        let exp_peak_gains = norm_l(coding.pgain_q[i]);
        let man_peak_gains = l_shl(coding.pgain_q[i], exp_peak_gains);
        let (man_pk_enrg, _lsb) = mpy_32_32_ss(man_peak_gains, man_peak_gains); // peak_gains square
        let exp_pk_enrg = shl(exp_peak_gains, 1); // Multiply by 2 due to squaring.
                                                  // True floating value = manPkEng x 2^(32 - 1 - expPkEnrg - 2*12). In this context, the
                                                  // 32-bit manPkEng is in Q0. 32 is due to Mpy_32_32() only providing the 32 MSBs of the
                                                  // 64 bits product. -1 is due fractional mode Multiply. 2*12 is due to square of Q12.
        floating_point_add(
            &mut coding.man_e_peak,
            &mut coding.exp_e_peak,
            man_pk_enrg,
            exp_pk_enrg,
        );
    }
    pgain_difidx[0] = pgain_cb_idx[0];

    // Huffman coding
    let mut hcode_l: i16 = 0;
    for &indx in &pgain_difidx[1..1 + vq_peaks_minus_1.max(0) as usize] {
        hcode_l = add(hcode_l, PGAIN_HUFFSIZN[indx as usize]);
    }

    let mut flag_n = HUFCODE;
    let tmp16 = l_mult0(GAINI_BITS, vq_peaks_minus_1) as i16;
    if sub(hcode_l, tmp16) >= 0 {
        hcode_l = tmp16;
        flag_n = NOHUFCODE;
    }

    push_indice(st, IND_FLAGN, flag_n as u16, 1);
    push_indice(st, IND_PG_IDX, pgain_difidx[0] as u16, GAIN0_BITS);

    for &j in &pgain_difidx[1..1 + vq_peaks_minus_1.max(0) as usize] {
        if flag_n != 0 {
            let m = PGAIN_HUFFNORM_FX[j as usize];
            let r = PGAIN_HUFFSIZN[j as usize];
            push_indice(st, IND_PG_IDX, m as u16, r);
        } else {
            push_indice(st, IND_PG_IDX, j as u16, GAINI_BITS);
        }
    }

    // Number of bits used for peak gain quantization
    coding.bits = add(FLAGN_BITS + GAIN0_BITS, hcode_l);
    coding
}

/// The PVQ part of `peak_vq_enc_fx`: choose the bands the `bit_budget` allows, quantise the
/// coefficients of the spectrum the peaks left (`coefs_out == 0`) with the PVQ and their gains
/// with `HVQ_PVQ_GAIN_BITS` bits each, and write the decoded bands to `coefs_out`. Returns the
/// bits used.
fn peak_vq_enc_pvq(
    st: &mut EncoderState,
    coefs: &[i32],
    coefs_out: &mut [i32],
    brate: i32,
    bit_budget: i16,
    ynrm: &[i16],
    r: &mut [i16],
    man_e_peak: i32,
    exp_e_peak: i16,
) -> i16 {
    let mut coefs_pvq = [0i16; HVQ_PVQ_BUF_LEN as usize]; // Q12
    let mut pvq_vector = [0i32; HVQ_PVQ_BUF_LEN as usize];
    let mut pvq_vector_norm = [0i16; HVQ_PVQ_BUF_LEN as usize];
    let mut fg_pred = [0i16; NB_SFM_MAX as usize];
    let mut pvq_norm = [0i16; MAX_PVQ_BANDS as usize];
    let mut npulses = [0i16; MAX_PVQ_BANDS as usize];
    let mut pvq_inp_vector = [0i16; HVQ_PVQ_BUF_LEN as usize];
    let mut k_sort = [0i16; MAX_PVQ_BANDS as usize];
    let mut rk = [0i16; MAX_PVQ_BANDS as usize];
    let mut gopt = [0i16; NB_SFM as usize];
    let mut sel_bnds = [0i16; HVQ_NUM_SFM_24K as usize];
    let mut hvq_band_end = [0i16; MAX_PVQ_BANDS as usize];
    let mut hvq_band_start = [0i16; MAX_PVQ_BANDS as usize];
    let mut hvq_band_width = [0i16; MAX_PVQ_BANDS as usize];
    let mut n_sel_bnds: i16 = 0;
    let mut bit_budget = bit_budget;

    // Calculate number of PVQ bands to code and assign bits
    let pvq_bands = hvq_pvq_bitalloc(
        bit_budget,
        brate,
        st.bwidth,
        ynrm,
        man_e_peak,
        exp_e_peak,
        &mut rk,
        r,
        &mut sel_bnds,
        &mut n_sel_bnds,
    );

    // Get band limits for concatenated PVQ target
    hvq_concat_bands(
        pvq_bands,
        &sel_bnds,
        n_sel_bnds,
        &mut hvq_band_start,
        &mut hvq_band_width,
        &mut hvq_band_end,
    );

    // Quantize PVQ bands
    let mut coefs_at = 0usize; // `pCoefs` and `pCoefsOut`
    let mut sel_at = 0usize;
    let mut vector_at = 0usize;
    for k in 0..pvq_bands.max(0) as usize {
        if sub(k as i16, sub(pvq_bands, n_sel_bnds)) >= 0 {
            coefs_at = BAND_START_HARM[sel_bnds[sel_at] as usize].max(0) as usize;
            sel_at += 1;
        }
        k_sort[k] = k as i16;
        let mut j: i16 = 0;
        let band_start_at = vector_at;
        while sub(j, hvq_band_width[k]) < 0 {
            if coefs_out[coefs_at] == 0 {
                pvq_vector[vector_at] = coefs[coefs_at]; // Q12
                vector_at += 1;
                j = add(j, 1);
            }
            coefs_at += 1;
        }
        pvq_norm[k] = logqnorm(&pvq_vector[band_start_at..], 12, 40, hvq_band_width[k], 0);
    }

    // Normalize coefficients
    normalizecoefs(
        &mut pvq_vector,
        &pvq_norm,
        pvq_bands,
        &hvq_band_start,
        &hvq_band_end,
        &mut pvq_vector_norm,
    );
    let q_coefs: i16 = 12;

    bit_budget = sub(bit_budget, i_mult2(HVQ_PVQ_GAIN_BITS, pvq_bands));

    let mut pvq_bits = bit_budget;
    set16(&mut npulses, 0, MAX_PVQ_BANDS);

    pvq_encode_frame(
        st,
        &pvq_vector_norm,
        q_coefs,
        &mut coefs_pvq,
        &mut gopt,
        &mut npulses,
        &mut pvq_inp_vector,
        &hvq_band_start,
        &hvq_band_end,
        &hvq_band_width,
        pvq_bands,
        &rk,
        pvq_bits,
        HQ_CORE,
    );

    for i in 0..pvq_bands.max(0) {
        k_sort[i as usize] = i;
    }

    fine_gain_pred(
        &hvq_band_start,
        &hvq_band_end,
        &hvq_band_width,
        &k_sort,
        &npulses,
        &[],
        None,
        pvq_bands,
        &mut coefs_pvq,
        &mut pvq_inp_vector,
        &mut fg_pred,
        HQ_CORE,
    );

    let mut coefs_out_at = 0usize;
    let mut sel_at = 0usize;
    let mut pvq_at = 0usize; // `pCoefsPvq`
    for k in 0..pvq_bands.max(0) as usize {
        let mut indx = pvq_norm[k];
        let mut exp1: i16 = 0;
        let mut tmp1 = ratio(i32::from(gopt[k]), i32::from(fg_pred[k]), &mut exp1);
        tmp1 = shr(tmp1, sub(1, exp1)); // Q13
                                        // dicn_fx in Q14, sorted_pvq_gain_pred_err_fx in Q13.
        let (normq, _) = mpy_32_16_ss(DICN_FX[indx as usize], tmp1);

        // normq in Q(14+(16+13)+1-32)=Q12
        pvq_norm[k] = logqnorm(&[normq], 12, 40, 1, 0);
        pvq_norm[k] = sub(pvq_norm[k], 8);
        if pvq_norm[k] < 0 {
            pvq_norm[k] = 0;
        }

        push_indice(st, IND_HVQ_PVQ_GAIN, pvq_norm[k] as u16, HVQ_PVQ_GAIN_BITS);
        pvq_bits = add(pvq_bits, HVQ_PVQ_GAIN_BITS);

        pvq_norm[k] = add(pvq_norm[k], 8);

        indx = pvq_norm[k];
        let normq = l_add(DICN_FX[indx as usize], 0); // in Q14
        let mut j: i16 = 0;
        if sub(k as i16, sub(pvq_bands, n_sel_bnds)) >= 0 {
            coefs_out_at = BAND_START_HARM[sel_bnds[sel_at] as usize].max(0) as usize;
            sel_at += 1;
        }
        while sub(j, hvq_band_width[k]) < 0 {
            if coefs_out[coefs_out_at] == 0 {
                let acc = l_mult(coefs_pvq[pvq_at], fg_pred[k]); // in Q(15 + 1 + 12 = 28)
                pvq_at += 1;
                let tmp16 = extract_h(acc); // in Q(28 - 16 = 12)
                                            // acc(Q11), normq(Q14), tmp16(Q12)
                let (acc, _) = mpy_32_16_ss(normq, tmp16);
                coefs_out[coefs_out_at] = l_shl(acc, 12 - 11); // Q12
                j = add(j, 1);
            }
            coefs_out_at += 1;
        }
    }
    pvq_bits
}

/// `quant_peaks_fx`: vector quantise the shape of the peak `peak_gains[pg]` (Q12, signed) and its
/// neighbours `vect_in` (Q12, starting two bins below the peak): the 4 bins around the peak are
/// divided by the gain and matched against the codebook of their class. `vect_out` (Q12) receives
/// the quantised bins and the gain itself at the peak; `overlap` is the number of bins shared with
/// the next peak, `vq_idx` the codebook index.
pub fn quant_peaks(
    st: &mut EncoderState,
    vect_in: &[i32],
    vect_out: &mut [i32],
    peak_gains: &[i32],
    pg: usize,
    vq_idx: &mut i16,
    overlap: i16,
    brate: i32,
    npeaks: i16,
) {
    let mut x = [0i16; 4]; // Qx
    let mut xq = [0i16; 4]; // Q15
    let mut weights = [1i16; 4]; // Q0
    let mut qx_vec = [0i16; 4];
    let mut qx: i16 = 15;
    let peak_gain = peak_gains[pg];

    // Divide vect_in[] by peak_gain to yield x[].
    let exp_peak_gain = norm_l(peak_gain); // exponent
    let mut man_peak_gain = extract_h(l_shl(peak_gain, exp_peak_gain)); // mantissa
    man_peak_gain = abs_s(man_peak_gain); // Prepare for div_s() only accepting +ve.
    for i in 0..4 {
        let indx = HVQ_INDEX_MAPPING_FX[i] as usize;
        let vect_in_value = l_add(vect_in[indx], 0);
        let mut exp_in = norm_l(vect_in_value); // exponent
        exp_in = sub(exp_in, 1);
        exp_in = exp_in.min(exp_peak_gain); // highest Q is Q15
        let mut man_in = extract_h(l_shl(vect_in_value, exp_in)); // mantissa
        man_in = abs_s(man_in); // Prepare for div_s() only accepting +ve.

        x[i] = div_s(man_in, man_peak_gain); // in Q(15+expIn-expPeakGain)

        qx_vec[i] = add(15, sub(exp_in, exp_peak_gain));
        qx = qx.min(qx_vec[i]);

        // Restore the sign destroyed by abs operations.
        if (vect_in_value ^ peak_gain) < 0 {
            // Check the sign bits (MSB).
            x[i] = negate(x[i]);
        }
    }
    for i in 0..4 {
        if sub(qx_vec[i], qx) != 0 {
            x[i] = shr(x[i], sub(qx_vec[i], qx)); // Qx
        }
    }
    let abs_peak_gain = l_abs(peak_gain);
    if vect_out[0] != 0 {
        // The previous peak overlaps this one. (The first peak has nothing before it: its
        // `vect_out[0]` is still zero, so `peak_gain[-1]` is never read.)
        let abs_peak_gain1 = if pg > 0 { l_abs(peak_gains[pg - 1]) } else { 0 };
        if l_sub(abs_peak_gain1, abs_peak_gain) > 0 {
            weights[0] = 0;
            if vect_out[1] != 0 {
                weights[1] = 0;
            }
        }
    }
    if overlap > 0 {
        let abs_peak_gain1 = l_abs(peak_gains.get(pg + 1).copied().unwrap_or(0));
        if l_sub(abs_peak_gain1, abs_peak_gain) > 0 {
            let indx = sub(4, overlap) as usize;
            for weight in &mut weights[indx..indx + overlap as usize] {
                *weight = 0;
            }
        }
    }

    // Classify. (w_vquant_fx() is hard-wired to dim = 4 = (HVQ_VQ_DIM - 1).)
    let cb_class = w_vquant(&x, qx, &weights, None, &HVQ_CLASS_C_FX, HVQ_NUM_CLASS, 0);
    let search_overlap = if brate == i32::from(HQ_24K40) {
        let indx = sub(HVQ_MAX_PEAKS_24K, npeaks);
        HVQ_CB_SEARCH_OVERLAP24K[indx as usize]
    } else {
        let indx = sub(HVQ_MAX_PEAKS_32K, npeaks);
        HVQ_CB_SEARCH_OVERLAP32K[indx as usize]
    };

    // Quantize
    let cb_size = add(HVQ_CB_SIZE / 2, search_overlap);
    if cb_class == 0 {
        *vq_idx = w_vquant(&x, qx, &weights, Some(&mut xq), &HVQ_PEAK_CB_FX, cb_size, 0);
        push_indice(st, IND_HVQ_PEAKS, 0, 1);
    } else if sub(cb_class, 1) == 0 {
        let indx = sub(HVQ_CB_SIZE * 2, shl(search_overlap, 2)) as usize;
        *vq_idx = w_vquant(
            &x,
            qx,
            &weights,
            Some(&mut xq),
            &HVQ_PEAK_CB_FX[indx..],
            cb_size,
            0,
        );
        *vq_idx = add(*vq_idx, sub(HVQ_CB_SIZE / 2, search_overlap));
        push_indice(st, IND_HVQ_PEAKS, 0, 1);
    } else if sub(cb_class, 2) == 0 {
        let indx = sub(HVQ_CB_SIZE * 2, shl(search_overlap, 2)) as usize;
        *vq_idx = w_vquant(
            &x,
            qx,
            &weights,
            Some(&mut xq),
            &HVQ_PEAK_CB_FX[indx..],
            cb_size,
            1,
        );
        *vq_idx = add(*vq_idx, sub(HVQ_CB_SIZE / 2, search_overlap));
        push_indice(st, IND_HVQ_PEAKS, 1, 1);
    } else {
        *vq_idx = w_vquant(&x, qx, &weights, Some(&mut xq), &HVQ_PEAK_CB_FX, cb_size, 1);
        push_indice(st, IND_HVQ_PEAKS, 1, 1);
    }

    for i in 0..4 {
        let indx = HVQ_INDEX_MAPPING_FX[i] as usize;
        if weights[i] != 0 {
            // peak_gains in Q12, xq in Q15 -> Q12.
            vect_out[indx] = mpy_32_16_ss(peak_gain, xq[i]).0;
        }
    }
    vect_out[2] = peak_gain; // vect_out in Q12
}

/// `sparse_code_pos_fx`: code the pulse positions `inp[0..length]` (absolute values) as a layer of
/// one bit per `HVQ_CP_L1_LEN` bins that hold a pulse and, for each such group, the index of its
/// pulse pattern. The bits (one per entry) are written to `result`; returns their number.
pub fn sparse_code_pos(inp: &[i16], length: i16, result: &mut [i16]) -> i16 {
    let mut layer2 = [0i16; HVQ_CP_L2_MAX as usize];
    let mut bits: i16 = 0;

    set16(&mut layer2, 0, HVQ_CP_L2_MAX);

    // layer_length = (short)((float)length/HVQ_CP_L1_LEN + 0.5);
    let layer_length = round_word(l_mult0(length, 13107)); // 0+16-16, 13107 is 1/5 in Q16

    for j in 0..layer_length {
        let tmp = i_mult2(add(j, 1), HVQ_CP_L1_LEN).min(length);
        for i in i_mult2(j, HVQ_CP_L1_LEN)..tmp {
            if inp[i as usize] != 0 {
                layer2[j as usize] = 1;
                break;
            }
        }
    }

    let layer_length_at = layer_length.max(0) as usize;
    result[..layer_length_at].copy_from_slice(&layer2[..layer_length_at]);
    bits = add(bits, layer_length);

    for j in 0..layer_length {
        if layer2[j as usize] != 0 {
            let mut val: i16 = 0;
            let tmp = i_mult2(add(j, 1), HVQ_CP_L1_LEN).min(length);
            for i in i_mult2(j, HVQ_CP_L1_LEN)..tmp {
                val = shl(val, 1);
                val |= inp[i as usize];
            }

            let mut idx: i16 = 0;
            while idx < HVQ_CP_MAP_LEN {
                if sub(HVQ_CP_LAYER1_MAP5[idx as usize], val) == 0 {
                    break;
                }
                idx += 1;
            }

            let mut mask = shl(1, HVQ_CP_MAP_IDX_LEN - 1);
            for i in 0..HVQ_CP_MAP_IDX_LEN {
                result[bits as usize] = shr(idx & mask, sub(HVQ_CP_MAP_IDX_LEN - 1, i));
                bits += 1;
                mask >>= 1;
            }
        }
    }

    bits
}

/// `hvq_code_pos_fx`: code the positions and signs of the peaks marked in `inp[0..length]` (+1 or
/// -1), either as Huffman coded distances between the peaks or sparsely, whichever takes fewer
/// bits. Returns the bits written.
pub fn hvq_code_pos(st: &mut EncoderState, inp: &[i16], length: i16, num_peaks: i16) -> i16 {
    let mut sparse_result = [0i16; 4 * HVQ_THRES_BIN_32K as usize / HVQ_CP_L1_LEN as usize];
    let mut delta = [0i16; PEAK_GAINS_LEN];
    let mut peak_idx = [0i16; PEAK_GAINS_LEN];
    let mut inp_abs = [0i16; HVQ_THRES_BIN_32K as usize];
    let mut inp_sign = [0i16; PEAK_GAINS_LEN];
    let mut bits: i16 = 0;

    // Extract sorted peak index vector and sign vector
    let mut j = 0usize;
    for i in 0..length.max(0) as usize {
        inp_abs[i] = abs_s(inp[i]);
        if inp[i] != 0 {
            peak_idx[j] = i as i16;
            inp_sign[j] = inp[i];
            j += 1;
        }
    }

    // Calculate delta
    delta[0] = add(peak_idx[0], HVQ_CP_HUFF_OFFSET);
    let mut delta_max = delta[0];
    for i in 1..num_peaks.max(0) as usize {
        delta[i] = sub(sub(peak_idx[i], peak_idx[i - 1]), HVQ_CP_HUFF_OFFSET);
        if sub(delta_max, delta[i]) < 0 {
            delta_max = delta[i];
        }
    }

    // Calculate bits needed for huffman coding of deltas
    let mut delta_bits: i16 = -1;
    if sub(delta_max, HVQ_CP_HUFF_MAX) <= 0 {
        delta_bits = 0;
        for &step in &delta[..num_peaks.max(0) as usize] {
            delta_bits = add(delta_bits, HVQ_CP_HUFF_LEN[step as usize]);
        }
    }

    // Calculate bits neeed for sparse coding
    let sparse_bits = sparse_code_pos(&inp_abs, length, &mut sparse_result);

    // Decide which coding mode to use
    if sub(delta_bits, sparse_bits) > 0 || delta_bits < 0 {
        push_indice(st, IND_POS_IDX, HVQ_CP_SPARSE as u16, 1);

        for &bit in &sparse_result[..sparse_bits as usize] {
            push_indice(st, IND_POS_IDX, bit as u16, 1);
        }
        bits = add(add(bits, sparse_bits), 1);
    } else {
        push_indice(st, IND_POS_IDX, HVQ_CP_DELTA as u16, 1);

        for &step in &delta[..num_peaks.max(0) as usize] {
            let j = step as usize;
            push_indice(
                st,
                IND_POS_IDX,
                HVQ_CP_HUFF_VAL[j] as u16,
                HVQ_CP_HUFF_LEN[j],
            );
        }
        bits = add(add(bits, delta_bits), 1);
    }

    // Send sign
    for &sign in &inp_sign[..num_peaks.max(0) as usize] {
        let mut tmp: i16 = 1;
        if sign < 0 {
            tmp = 0;
        }
        push_indice(st, IND_POS_IDX, tmp as u16, 1);
    }
    bits = add(bits, num_peaks);

    bits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::com::bitstream::reset_indices_enc;

    fn fresh() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        st
    }

    #[test]
    fn a_single_pulse_is_coded_by_its_group_and_its_pattern() {
        // 10 bins: two groups of 5; the pulse is in the first, at its start: pattern 0b10000 = 16,
        // the first entry of the pattern table
        let mut inp = [0i16; 10];
        inp[0] = 1;
        let mut result = [0i16; 16];
        let bits = sparse_code_pos(&inp, 10, &mut result);
        assert_eq!(bits, 2 + 3);
        assert_eq!(result[..5], [1, 0, 0, 0, 0]);
    }

    #[test]
    fn the_pattern_index_is_written_most_significant_bit_first() {
        // pattern 0b10010 = 18 is entry 5 = 0b101
        let mut inp = [0i16; 5];
        inp[0] = 1;
        inp[3] = 1;
        let mut result = [0i16; 16];
        let bits = sparse_code_pos(&inp, 5, &mut result);
        assert_eq!(bits, 1 + 3);
        assert_eq!(result[..4], [1, 1, 0, 1]);
    }

    #[test]
    fn the_peaks_are_coded_by_the_shorter_of_the_distance_code_and_the_sparse_code() {
        let mut st = fresh();
        let mut inp = [0i16; 224];
        inp[10] = 1;
        inp[20] = -1;
        inp[40] = 1;
        let bits = hvq_code_pos(&mut st, &inp, 224, 3);
        let delta = [
            10 + HVQ_CP_HUFF_OFFSET,
            10 - HVQ_CP_HUFF_OFFSET,
            20 - HVQ_CP_HUFF_OFFSET,
        ];
        let delta_bits: i16 = delta
            .iter()
            .map(|&step| HVQ_CP_HUFF_LEN[step as usize])
            .sum();
        let mut sparse = [0i16; 256];
        let abs: Vec<i16> = inp.iter().map(|value| value.abs()).collect();
        let sparse_bits = sparse_code_pos(&abs, 224, &mut sparse);
        // mode flag + the cheaper code + one sign bit per peak
        assert_eq!(bits, 1 + delta_bits.min(sparse_bits) + 3);
        let used: Vec<_> = st
            .ind_list
            .iter()
            .filter(|index| index.nb_bits != -1)
            .collect();
        let first = used[0].value;
        assert_eq!(first, if delta_bits > sparse_bits { 1 } else { 0 });
        // the signs close the code: 1 for positive, 0 for negative
        let signs: Vec<_> = used[used.len() - 3..]
            .iter()
            .map(|index| index.value)
            .collect();
        assert_eq!(signs, [1, 0, 1]);
    }

    #[test]
    fn a_gap_too_wide_for_the_distance_code_falls_back_to_the_sparse_code() {
        let mut st = fresh();
        let mut inp = [0i16; 320];
        inp[5] = 1;
        inp[200] = 1; // a distance of 192 is beyond the table (HVQ_CP_HUFF_MAX)
        hvq_code_pos(&mut st, &inp, 320, 2);
        let first = st
            .ind_list
            .iter()
            .find(|index| index.nb_bits != -1)
            .map(|index| index.value);
        assert_eq!(first, Some(HVQ_CP_SPARSE as u16));
    }
}
