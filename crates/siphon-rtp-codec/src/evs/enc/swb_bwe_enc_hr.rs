//! TS 26.442 `lib_enc/swb_bwe_enc_hr_fx.c`: the high rate SWB / FB bandwidth extension encoder
//! (TS 26.445 §5.3.3.2.3 style MDCT coding of 14.4 to 20 kHz at 16 kbit/s): the input is windowed
//! and transformed by the MDCT, a global gain and a band envelope are coded, and the normalised
//! spectrum goes through the AVQ (four short blocks for a transient frame, with an optional
//! second stage on the non-transient frames).

#![allow(clippy::needless_range_loop)]

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    ALDO_WINDOW, BWE_HR_NONTRANS_EN_LIMIT1_FX_Q15, BWE_HR_NONTRANS_EN_LIMIT2_FX_Q14,
    BWE_HR_NONTRANS_EN_LIMIT3_FX_Q15, BWE_HR_TRANS_EN_LIMIT1_FX_Q16, BWE_HR_TRANS_EN_LIMIT2_FX_Q16,
    BWE_HR_TRANS_EN_LIMIT3_FX_Q16, END_FREQ_BWE_FULL_FB, FB_BWE_HIGHRATE, HQ_CORE, IND_HR_ENVELOPE,
    IND_HR_GAIN, IND_HR_HF_GAIN, IND_HR_IS_TRANSIENT, IND_UNUSED, LG10_MAX_GLOB_GAIN_BWE_HR_Q13,
    LG10_MIN_GLOB_GAIN_BWE_HR_Q14, L_FRAME32K, L_FRAME48K, NBITS_ENVELOPE_BWE_HR1,
    NBITS_ENVELOPE_BWE_HR2, NBITS_ENVELOPE_BWE_HR_TR, NBITS_GLOB_GAIN_BWE_HR, NBITS_HF_GAIN_BWE_HR,
    NBITS_THRESH_BWE_HR, NSV_MAX, NUM_ENVLOPE_CODE_HR1, NUM_ENVLOPE_CODE_HR2,
    NUM_ENVLOPE_CODE_HR_TR, NUM_ENVLOPE_CODE_HR_TR2, NUM_NONTRANS_END_FREQ_COEF,
    NUM_NONTRANS_START_FREQ_COEF, NUM_TIME_SWITCHING_BLOCKS, NUM_TRANS_END_FREQ_COEF,
    NUM_TRANS_START_FREQ_COEF, N_BANDS_BWE_HR, N_BANDS_TRANS_BWE_HR, SWB_BWE_HIGHRATE, WIDTH_BAND,
    WIDTH_NONTRANS_FREQ_COEF, WIDTH_TRANS_FREQ_COEF,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::math_op::i_mult2;
use crate::evs::com::tools::{
    calc_energy_autoscaled, copy_scale_sig, copy_scale_sig32_16, find_max_norm16, find_max_norm32,
    invert16, sqrt_ratio32, sum16,
};
use crate::evs::com::trans_direct::direct_transform;
use crate::evs::com::wtda::wtda;
use crate::evs::enc::avq_cod::{avq_cod, avq_encmux};
use crate::evs::enc::detect_transient::detect_transient;
use crate::evs::enc::enc_higher_acelp::gain_quant;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{SWB_HR_ENV_CODE1_FX, SWB_HR_ENV_CODE2_FX, SWB_HR_ENV_CODE3_FX};
use crate::itu::basic_ops::{
    add, extract_l, l_abs, l_deposit_l, l_msu, l_mult, l_shl, l_shr, l_sub, mult, negate, norm_l,
    round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_msu0, l_mult0};

/// `NUM_TIME_SW_BLKS_SHIFT`
const NUM_TIME_SW_BLKS_SHIFT: i16 = 2;
/// `NUM_TIME_SW_BLKS_MASK`
const NUM_TIME_SW_BLKS_MASK: i16 = NUM_TIME_SWITCHING_BLOCKS - 1;
/// `WIDTH_BAND_SHIFT`
const WIDTH_BAND_SHIFT: i16 = 3;
/// `DETECT_TRANSIENT_MAX_Q`: the largest scaling of the input to `detect_transient_fx`.
const DETECT_TRANSIENT_MAX_Q: i16 = 11 + 2;
/// `MAX_Q_NEW_INPUT`
const MAX_Q_NEW_INPUT: i16 = 8;
/// `NON_TRANSIENT_RESCALE_Q_GUARD`
const NON_TRANSIENT_RESCALE_Q_GUARD: i16 = 4;
/// `TRANSIENT_RESCALE_Q_GUARD`
const TRANSIENT_RESCALE_Q_GUARD: i16 = 0;
/// `SPECTRUM_RESCALE_Q_GUARD`
const SPECTRUM_RESCALE_Q_GUARD: i16 = 1;
/// `MAX_Q_UPSCALING`
const MAX_Q_UPSCALING: i16 = 6;
/// `MAX_AVQ_COD_Q_IN`: AVQ_cod overflows with more than Q14 input.
const MAX_AVQ_COD_Q_IN: i16 = 14;
/// The spectrum buffers hold one frame of the largest input rate (`L_FRAME48k`).
const FRAME_MAX: usize = L_FRAME48K as usize;
/// `NSV_MAX`
const SUBVECTORS_MAX: usize = NSV_MAX as usize;
/// Samples of one subband block of a transient frame that the coder keeps
/// (`L_FRAME32k/NUM_TIME_SWITCHING_BLOCKS - NUM_TRANS_START_FREQ_COEF`).
const TRANS_BLOCK_KEPT: i16 = L_FRAME32K / NUM_TIME_SWITCHING_BLOCKS - NUM_TRANS_START_FREQ_COEF;
/// `2*END_FREQ_BWE_FULL_FB/50`: the FB bandwidth in 25 Hz MDCT bins (the product does not fit in 16
/// bits, as in the C `int`).
const FB_END_BIN: i16 = (2 * END_FREQ_BWE_FULL_FB as i32 / 50) as i16;

/// `en_band_quant_fx`: quantise the pair `en_band[0..2]` against the `n` two-value codevectors of
/// `env_code` (least squared error, the first of equals) and replace it by the chosen codevector.
/// Returns the codevector's index.
pub fn en_band_quant(en_band: &mut [i16], env_code: &[i16], n: i16) -> i16 {
    let mut l_maxerr: i32 = 2_147_483_647;
    let mut ind: i16 = 0;

    for i in 0..usize::try_from(n).unwrap_or(0) {
        // This is More Efficient
        let mut tmp16 = sub(en_band[0], env_code[i * 2]);
        let mut l_err = l_mult0(tmp16, tmp16);
        tmp16 = sub(en_band[1], env_code[i * 2 + 1]);
        l_err = l_mac0(l_err, tmp16, tmp16);

        if l_sub(l_err, l_maxerr) < 0 {
            ind = i as i16;
        }
        l_maxerr = l_maxerr.min(l_err);
    }

    let ind_at = usize::try_from(ind).unwrap_or(0);
    en_band[0] = env_code[2 * ind_at];
    en_band[1] = env_code[2 * ind_at + 1];
    ind
}

/// `Sqrt_Ratio32` with the output exponent as a result (the C passes the same variable as an
/// input exponent and as the output).
fn sqrt_ratio(l_val1: i32, exp1: i16, l_val2: i32, exp2: i16) -> (i32, i16) {
    let mut exp = 0;
    let value = sqrt_ratio32(l_val1, exp1, l_val2, exp2, &mut exp);
    (value, exp)
}

/// `Calc_Energy_Autoscaled` with the energy exponent as a result.
fn energy_autoscaled(signal: &[i16], signal_exp: i16, len: i16) -> (i32, i16) {
    let mut energy_exp = 0;
    let energy = calc_energy_autoscaled(signal, signal_exp, len, &mut energy_exp);
    (energy, energy_exp)
}

/// `swb_bwe_enc_hr_fx`: the high rate SWB BWE encoder (FB too, at `extl` `FB_BWE_HIGHRATE`).
///
/// `new_input_at` is the index in `st.input_buff` of the C pointer `new_input_fx` (`st->input -
/// delay`, `new_input_exp` its exponent `Q_syn2`), `input_frame` the frame length and `unbits` the
/// AVQ bits the core left unused. The MDCT memory `L_old_wtda_swb` is reset when the last frame
/// was an HQ core frame or had another extension layer. The input is windowed in place when its
/// exponent is below the memory's (as `wtda_fx` does).
pub fn swb_bwe_enc_hr(
    st: &mut EncoderState,
    new_input_at: usize,
    new_input_exp: i16,
    input_frame: i16,
    coder_type: i16,
    unbits: i16,
) {
    let frame = usize::try_from(input_frame).unwrap_or(0).min(FRAME_MAX);
    let mut t_audio32 = [0i32; FRAME_MAX];
    let mut t_audio = [0i16; FRAME_MAX]; // t_audio_fx
    let mut l_t_audio_tmp = [0i32; FRAME_MAX];

    // reset memories in case that last frame was a different technology
    if sub(st.last_core, HQ_CORE) == 0 || sub(st.last_extl, st.extl) != 0 {
        st.l_old_wtda_swb.fill(0);
        st.q_old_wtda = 0;
    }

    // calculate SWB BWE bit-budget (extension layer bit-rate + AVQ unused bits from the core
    // layer): nBits = st->extl_brate/50 + unbits; st->extl_brate_fx is always 16kbps
    let n_bits = add(320, unbits);
    let n_bits_total = n_bits;

    // detect transient frames
    // Calc Room for Energy
    let mut temp = norm_l(st.energy_lt);
    // Calc Max Exponent for 'new_input_fx'
    temp = shr(temp, 1);
    temp = add(temp, st.energy_lt_fx_exp);
    temp = sub(temp, new_input_exp);
    // Do not Upscale
    temp = temp.min(0);
    // Limit Input to 'Q_DETECT_TRANSIENT_MAX_Q' (to avoid overflow in 'detect_transient_fx' for
    // Energy Loop)
    let mut exp1 = find_max_norm16(&st.input_buff[new_input_at..], input_frame);
    exp1 = sub(exp1, 15 - DETECT_TRANSIENT_MAX_Q);
    // Downscale at Least by 'exp1'
    temp = temp.min(exp1);
    // Set Exponent of Input
    exp1 = add(new_input_exp, temp);
    copy_scale_sig(
        &st.input_buff[new_input_at..],
        &mut t_audio,
        input_frame,
        temp,
    );

    // Bring Energy in 2*Q'exp1'
    st.energy_lt = l_shl(st.energy_lt, shl(sub(exp1, st.energy_lt_fx_exp), 1));
    let is_transient = detect_transient(&t_audio, input_frame, coder_type, exp1, st);
    st.energy_lt_fx_exp = exp1;
    push_indice(st, IND_HR_IS_TRANSIENT, is_transient as u16, 1);

    // OLA and MDCT: to bring back to Q15 + 'new_input_fx_exp'. Save the exponent of the memory
    // (relative to Q15)
    st.q_old_wtda = new_input_exp;
    let mut mdct_exp: i16 = 0;
    wtda(
        &mut st.input_buff,
        new_input_at,
        &mut mdct_exp,
        &mut l_t_audio_tmp,
        Some(&mut st.l_old_wtda_swb),
        &mut st.q_old_wtda,
        ALDO_WINDOW,
        ALDO_WINDOW,
        input_frame,
    );
    direct_transform(
        &l_t_audio_tmp,
        &mut t_audio32,
        is_transient,
        input_frame,
        &mut mdct_exp,
    );

    // Convert to 16 Bits (Calc Shift Required to Stay within MAX_Q_NEW_INPUT)
    let mut scl = sub(16 + MAX_Q_NEW_INPUT, mdct_exp);
    // Possible to Upscale?
    if scl > 0 {
        // Yes: calc room to upscale, and stay within MAX_Q_NEW_INPUT
        let room = find_max_norm32(&t_audio32, input_frame);
        scl = scl.min(room);
    }
    copy_scale_sig32_16(&t_audio32, &mut t_audio, input_frame, scl);
    let t_audio_exp = add(sub(mdct_exp, 16), scl);

    let mut n_bits = if is_transient != 0 {
        swb_bwe_enc_hr_transient(
            st,
            &mut t_audio[..frame],
            t_audio_exp,
            n_bits_total,
            input_frame,
        )
    } else {
        swb_bwe_enc_hr_stationary(
            st,
            &mut t_audio[..frame],
            t_audio_exp,
            n_bits,
            n_bits_total,
            input_frame,
        )
    };

    // write unused bits
    while n_bits > 0 {
        let i = n_bits.min(16);
        push_indice(st, IND_UNUSED, 0, i);
        n_bits = sub(n_bits, i);
    }
}

/// The width of the noncoded (blind estimated) spectrum of a transient block.
fn transient_width_noncoded(extl: i16) -> i16 {
    if sub(extl, SWB_BWE_HIGHRATE) == 0 {
        L_FRAME32K / NUM_TIME_SWITCHING_BLOCKS - NUM_TRANS_END_FREQ_COEF
    } else {
        // st->extl == FB_BWE_HIGHRATE
        FB_END_BIN / NUM_TIME_SWITCHING_BLOCKS - NUM_TRANS_END_FREQ_COEF
    }
}

/// Transient frames of `swb_bwe_enc_hr_fx`: processing in four blocks (subframes).
fn swb_bwe_enc_hr_transient(
    st: &mut EncoderState,
    t_audio: &mut [i16],
    t_audio_exp: i16,
    n_bits_total: i16,
    input_frame: i16,
) -> i16 {
    let mut x_norm = [0i16; SUBVECTORS_MAX * (WIDTH_BAND as usize + 1)];
    let mut en_band = [0i16; N_BANDS_BWE_HR as usize];
    let mut nq = [0i16; SUBVECTORS_MAX];
    let mut ind2: i16 = 0;
    let mut l_en_noncoded: i32 = 0; // in Q16
    let mut en_noncoded_exp: i16 = 0;

    // is_transient flag
    let mut n_bits: i16 = -1;
    // 'nBits_block = nBits_total / NUM_TIME_SWITCHING_BLOCKS'
    let n_bits_block = shr(n_bits_total, NUM_TIME_SW_BLKS_SHIFT);
    // 'nBits += nBits_total % NUM_TIME_SWITCHING_BLOCKS'
    n_bits = add(n_bits, n_bits_total & NUM_TIME_SW_BLKS_MASK);

    // set width of noncoded (blind estimated) spectrum
    let width_noncoded = transient_width_noncoded(st.extl);

    // Find Max Scaling on Remaining Frequencies (after frequencies of non interest are zeroed)
    let temp = shr(input_frame, NUM_TIME_SW_BLKS_SHIFT);
    let mut scl: i16 = 99;
    let mut k: i16 = 0;
    while k < input_frame {
        // from t_audio_fx[k..NUM_TRANS_START_FREQ_COEF+k-1] will be zeroed out AND from
        // t_audio_fx[k+L_FRAME32k/NUM_TIME_SWITCHING_BLOCKS..k+switching_block_length-1] will be
        // zeroed out: find Max Scaling on Remaining Frequencies
        let start = (NUM_TRANS_START_FREQ_COEF + k) as usize;
        scl = find_max_norm16(&t_audio[start..], TRANS_BLOCK_KEPT).min(scl);
        if scl == 0 {
            break;
        }
        k = add(k, temp);
    }

    // Need to Keep at Least some Guard Bits
    scl = 0.max(sub(scl, TRANSIENT_RESCALE_Q_GUARD));
    // Reduce if 't_audio_fx_exp' is Q14 or more (AVQ Cod overflow with more than Q14 Input)
    scl = sub(scl, 0.max(sub(add(scl, t_audio_exp), MAX_AVQ_COD_Q_IN)));

    // Update Exponent of 't_audio_fx'. Here the Signal is not Upscaled yet and some adjustment to
    // 't_audio_fx_exp' will be used until the signal is indeed upscaled by 'scl'. That occurs at
    // the 'normalization with global gain'.
    let t_audio_exp = add(t_audio_exp, scl);

    for k in 0..NUM_TIME_SWITCHING_BLOCKS {
        n_bits = add(n_bits, n_bits_block);
        let block =
            usize::try_from(i_mult2(k, shr(input_frame, NUM_TIME_SW_BLKS_SHIFT))).unwrap_or(0);

        // Calculate Original Exponent (because the part of the signal that is used to Calculate
        // the Energy is not yet Scaled)
        let mut j = sub(t_audio_exp, scl);

        // compute energy of noncoded (14.4-20kHz) spectrum
        if sub(st.extl, FB_BWE_HIGHRATE) == 0 {
            let at = block + NUM_TRANS_END_FREQ_COEF as usize;
            let (l_tmp, temp2) = energy_autoscaled(&t_audio[at..], j, width_noncoded);
            let (value, exp) = sqrt_ratio(l_tmp, temp2, l_deposit_l(width_noncoded), 0);
            l_en_noncoded = value;
            en_noncoded_exp = sub(31, exp);
        }

        // keep only frequencies in interest
        t_audio[block..block + NUM_TRANS_START_FREQ_COEF as usize].fill(0);
        let tail = block + (L_FRAME32K / NUM_TIME_SWITCHING_BLOCKS) as usize;
        let tail_len =
            usize::try_from(shr(sub(input_frame, L_FRAME32K), NUM_TIME_SW_BLKS_SHIFT)).unwrap_or(0);
        t_audio[tail..tail + tail_len].fill(0);

        // global gain coding: compute and quantize global energy.
        // Original float Code: 'gain = (float)sqrt( gain ) /
        // (WIDTH_TRANS_FREQ_COEF*N_BANDS_TRANS_BWE_HR)'. Put Divisor to Square to Move it Inside
        // the Sqrt.
        let band_start = block + NUM_TRANS_START_FREQ_COEF as usize;
        let l_temp = l_mult0(
            WIDTH_TRANS_FREQ_COEF * N_BANDS_TRANS_BWE_HR,
            WIDTH_TRANS_FREQ_COEF * N_BANDS_TRANS_BWE_HR,
        );
        let (l_tmp, temp2) = energy_autoscaled(
            &t_audio[band_start..],
            j,
            WIDTH_TRANS_FREQ_COEF * N_BANDS_TRANS_BWE_HR,
        );
        let (l_tmp, exp2) = sqrt_ratio(l_tmp, temp2, l_temp, 0 /* l_temp is in Q0 */);
        // Put in Q16 (31: 'L_tmp' is already in Q31)
        let l_gain = l_shr(l_tmp, sub(31 - 16, exp2));
        let mut gain1 = 0i16;
        let mut exp1 = 0i16;
        let ind1 = gain_quant(
            l_gain,
            &mut gain1,
            LG10_MIN_GLOB_GAIN_BWE_HR_Q14,
            LG10_MAX_GLOB_GAIN_BWE_HR_Q13,
            NBITS_GLOB_GAIN_BWE_HR,
            &mut exp1,
        );
        push_indice(st, IND_HR_GAIN, ind1 as u16, NBITS_GLOB_GAIN_BWE_HR);
        n_bits = sub(n_bits, NBITS_GLOB_GAIN_BWE_HR);

        // normalization with global gain
        let mut temp2 = negate(exp1);
        let gain2 = invert16(gain1, &mut temp2);
        // Also Upscale by 'scl'
        temp2 = sub(temp2, scl);
        let mut at = band_start;
        for _ in 0..WIDTH_TRANS_FREQ_COEF * N_BANDS_TRANS_BWE_HR {
            let l_temp = l_shr(l_mult(t_audio[at], gain2), temp2);
            t_audio[at] = round_word(l_temp);
            at += 1;
        }
        for _ in WIDTH_TRANS_FREQ_COEF * N_BANDS_TRANS_BWE_HR..TRANS_BLOCK_KEPT {
            t_audio[at] = shl(t_audio[at], scl);
            at += 1;
        }

        // envelope coding: compute energy per band
        let mut at = band_start;
        for band in en_band.iter_mut().take(N_BANDS_TRANS_BWE_HR as usize) {
            let (l_temp, temp2) =
                energy_autoscaled(&t_audio[at..], t_audio_exp, WIDTH_TRANS_FREQ_COEF);
            at += WIDTH_TRANS_FREQ_COEF as usize;
            // WIDTH_TRANS_FREQ_COEF is in Q0
            let (l_temp, temp2) = sqrt_ratio(l_temp, temp2, i32::from(WIDTH_TRANS_FREQ_COEF), 0);
            *band = round_word(l_shr(l_temp, sub(15 - 9, temp2)));
        }

        // Q energy per band
        let ind1;
        if k == 0 {
            ind1 = en_band_quant(&mut en_band, &SWB_HR_ENV_CODE3_FX, NUM_ENVLOPE_CODE_HR_TR);
            push_indice(st, IND_HR_ENVELOPE, ind1 as u16, NBITS_ENVELOPE_BWE_HR_TR);
            n_bits = sub(n_bits, NBITS_ENVELOPE_BWE_HR_TR);
            ind2 = ind1;
        } else {
            ind1 = if sub(ind2, NUM_ENVLOPE_CODE_HR_TR2) < 0 {
                en_band_quant(&mut en_band, &SWB_HR_ENV_CODE3_FX, NUM_ENVLOPE_CODE_HR_TR2)
            } else {
                en_band_quant(
                    &mut en_band,
                    &SWB_HR_ENV_CODE3_FX[(NUM_ENVLOPE_CODE_HR_TR2 * 2) as usize..],
                    NUM_ENVLOPE_CODE_HR_TR2,
                )
            };
            push_indice(
                st,
                IND_HR_ENVELOPE,
                ind1 as u16,
                NBITS_ENVELOPE_BWE_HR_TR - 1,
            );
            n_bits = sub(n_bits, NBITS_ENVELOPE_BWE_HR_TR - 1);
        }

        // normalize spectrum per bands
        let mut at = band_start;
        for band in en_band.iter().take(N_BANDS_TRANS_BWE_HR as usize) {
            let mut temp2: i16 = 9;
            let gain2 = invert16(*band, &mut temp2);
            for _ in 0..WIDTH_TRANS_FREQ_COEF {
                let l_temp = l_shr(l_mult(t_audio[at], gain2), temp2);
                t_audio[at] = round_word(l_temp);
                at += 1;
            }
        }

        // estimate energy of noncoded spectrum (14.4-20kHz)
        let last_band = en_band[N_BANDS_TRANS_BWE_HR as usize - 1];
        if sub(st.extl, SWB_BWE_HIGHRATE) != 0 {
            // st->extl == FB_BWE_HIGHRATE: 'en_noncoded /= (gain * en_band[N_BANDS_TRANS_BWE_HR-1])'
            // Normalize 'L_en_noncoded_fx'
            j = norm_l(l_en_noncoded);
            l_en_noncoded = l_shl(l_en_noncoded, j);
            en_noncoded_exp = add(en_noncoded_exp, j);
            // Calc Divisor
            let mut l_temp = l_mult0(gain1, last_band);
            // Normalize Divisor
            let mut temp2 = norm_l(l_temp);
            l_temp = l_shl(l_temp, temp2);
            temp2 = sub(add(9, temp2), exp1); // Q9 for 'en_band_fx'
            j = invert16(round_word(l_temp), &mut temp2);
            l_temp = mult_32_16(l_en_noncoded, j);
            temp2 = add(temp2, en_noncoded_exp);
            // Put in Q16
            l_temp = l_shr(l_temp, temp2);
            // The reference also stores the noncoded energy it settles on (`L_en_noncoded_fx`,
            // Q16+9) here; the next block recomputes it before use and nothing reads it after the
            // last block, so only the index is kept.
            let ratio_index = if l_msu0(l_temp, BWE_HR_TRANS_EN_LIMIT1_FX_Q16, 1) < 0 {
                1
            } else if l_msu0(l_temp, BWE_HR_TRANS_EN_LIMIT2_FX_Q16, 1) < 0 {
                2
            } else if l_msu0(l_temp, BWE_HR_TRANS_EN_LIMIT3_FX_Q16, 1) < 0 {
                3
            } else {
                0
            };
            push_indice(st, IND_HR_HF_GAIN, ratio_index, NBITS_HF_GAIN_BWE_HR);
            n_bits = sub(n_bits, NBITS_HF_GAIN_BWE_HR);
        }

        // AVQ coding (quantize normalized spectrum)
        let nsv = (NUM_TRANS_END_FREQ_COEF - NUM_TRANS_START_FREQ_COEF) / WIDTH_BAND;
        avq_cod(
            &t_audio[band_start..],
            &mut x_norm,
            n_bits,
            nsv,
            t_audio_exp,
        );
        avq_encmux(st, st.extl, &mut x_norm, &mut n_bits, nsv, &mut nq);
    }
    n_bits
}

/// Non-transient frames of `swb_bwe_enc_hr_fx`.
fn swb_bwe_enc_hr_stationary(
    st: &mut EncoderState,
    t_audio: &mut [i16],
    t_audio_exp: i16,
    n_bits: i16,
    n_bits_total: i16,
    input_frame: i16,
) -> i16 {
    let mut x_norm = [0i16; SUBVECTORS_MAX * (WIDTH_BAND as usize + 1)];
    let mut t_audio_tmp = [0i16; FRAME_MAX];
    let mut en_band = [0i16; N_BANDS_BWE_HR as usize];
    let mut nq = [0i16; SUBVECTORS_MAX];
    let mut l_t_audio_tmp = [0i32; (N_BANDS_BWE_HR * WIDTH_NONTRANS_FREQ_COEF) as usize];
    let mut l_en_noncoded: i32 = 0; // in Q16
    let mut en_noncoded_exp: i16 = 0;
    let start = NUM_NONTRANS_START_FREQ_COEF as usize;
    let width = (NUM_NONTRANS_END_FREQ_COEF - NUM_NONTRANS_START_FREQ_COEF) as usize;
    let kept = (N_BANDS_BWE_HR * WIDTH_NONTRANS_FREQ_COEF) as usize;

    // subtract one bit for is_transient flag
    let mut n_bits = sub(n_bits, 1);
    let mut t_audio_exp = t_audio_exp;

    // set width of noncoded (blind estimated) spectrum
    let width_noncoded = if sub(st.extl, SWB_BWE_HIGHRATE) == 0 {
        L_FRAME32K - NUM_NONTRANS_END_FREQ_COEF
    } else {
        // st->extl == FB_BWE_HIGHRATE
        FB_END_BIN - NUM_NONTRANS_END_FREQ_COEF
    };

    // compute energy of noncoded (14.4-20kHz) spectrum
    if sub(st.extl, FB_BWE_HIGHRATE) == 0 {
        let (l_tmp, temp2) = energy_autoscaled(
            &t_audio[NUM_NONTRANS_END_FREQ_COEF as usize..],
            t_audio_exp,
            width_noncoded,
        );
        let (value, exp) = sqrt_ratio(l_tmp, temp2, l_deposit_l(width_noncoded), 0);
        l_en_noncoded = value;
        en_noncoded_exp = sub(31, exp);
    }

    // keep only frequencies in interest
    t_audio[..start].fill(0);
    let end = NUM_NONTRANS_END_FREQ_COEF as usize;
    let end_len = usize::try_from(sub(input_frame, NUM_NONTRANS_END_FREQ_COEF)).unwrap_or(0);
    t_audio[end..end + end_len].fill(0);

    // global gain coding: compute and quantize global gain.
    // Original float Code: 'gain = (float)sqrt( gain ) / (WIDTH_NONTRANS_FREQ_COEF*N_BANDS_BWE_HR)'.
    // Put Divisor to Square to Move it Inside the Sqrt.
    let (l_tmp, temp2) = energy_autoscaled(
        &t_audio[start..],
        t_audio_exp,
        WIDTH_NONTRANS_FREQ_COEF * N_BANDS_BWE_HR,
    );
    let l_temp = l_mult0(
        WIDTH_NONTRANS_FREQ_COEF * N_BANDS_BWE_HR,
        WIDTH_NONTRANS_FREQ_COEF * N_BANDS_BWE_HR,
    );
    let (l_tmp, exp2) = sqrt_ratio(l_tmp, temp2, l_temp, 0 /* l_temp is in Q0 */);
    // Put in Q16 (31: 'L_tmp' is already in Q31)
    let l_gain = l_shr(l_tmp, sub(31 - 16, exp2));
    let mut gain1 = 0i16;
    let mut exp1 = 0i16;
    let mut ind1 = gain_quant(
        l_gain,
        &mut gain1,
        LG10_MIN_GLOB_GAIN_BWE_HR_Q14,
        LG10_MAX_GLOB_GAIN_BWE_HR_Q13,
        NBITS_GLOB_GAIN_BWE_HR,
        &mut exp1,
    );
    push_indice(st, IND_HR_GAIN, ind1 as u16, NBITS_GLOB_GAIN_BWE_HR);
    n_bits = sub(n_bits, NBITS_GLOB_GAIN_BWE_HR);

    // normalization with global gain: Find Max Scaling on Remaining Frequencies
    let mut temp2 = find_max_norm16(
        &t_audio[start..],
        NUM_NONTRANS_END_FREQ_COEF - NUM_NONTRANS_START_FREQ_COEF,
    );
    temp2 = 0.max(sub(temp2, NON_TRANSIENT_RESCALE_Q_GUARD));
    temp2 = temp2.min(MAX_Q_UPSCALING);
    t_audio_exp = add(t_audio_exp, temp2);
    temp2 = sub(temp2, exp1);
    let temp = invert16(gain1, &mut temp2);
    for sample in &mut t_audio[start..start + kept] {
        let l_temp = l_shr(l_mult(*sample, temp), temp2);
        *sample = round_word(l_temp);
    }

    // envelope coding: compute energy per band
    let mut at = start;
    for band in en_band.iter_mut() {
        let (l_temp, temp2) =
            energy_autoscaled(&t_audio[at..], t_audio_exp, WIDTH_NONTRANS_FREQ_COEF);
        at += WIDTH_NONTRANS_FREQ_COEF as usize;
        let (l_temp, temp2) = sqrt_ratio(l_temp, temp2, i32::from(WIDTH_NONTRANS_FREQ_COEF), 0);
        *band = round_word(l_shr(l_temp, sub(15 - 9, temp2))); // Put in Q9
    }

    // Q energy per band
    ind1 = en_band_quant(&mut en_band, &SWB_HR_ENV_CODE1_FX, NUM_ENVLOPE_CODE_HR1);
    let mut ind2 = en_band_quant(
        &mut en_band[2..],
        &SWB_HR_ENV_CODE2_FX,
        NUM_ENVLOPE_CODE_HR2,
    );
    push_indice(st, IND_HR_ENVELOPE, ind1 as u16, NBITS_ENVELOPE_BWE_HR1);
    push_indice(st, IND_HR_ENVELOPE, ind2 as u16, NBITS_ENVELOPE_BWE_HR2);
    n_bits = sub(n_bits, NBITS_ENVELOPE_BWE_HR1 + NBITS_ENVELOPE_BWE_HR2);

    // normalize spectrum per bands
    let mut at = start;
    let mut out = 0usize;
    for band in &en_band {
        let mut temp2: i16 = 9; // 'en_band_fx' is in Q9
        let temp = invert16(*band, &mut temp2);
        for _ in 0..WIDTH_NONTRANS_FREQ_COEF {
            let l_temp = l_shr(l_mult(t_audio[at], temp), temp2);
            at += 1;
            l_t_audio_tmp[out] = l_temp;
            out += 1;
        }
    }

    // Find Max Scaling
    let mut l_temp = l_abs(l_t_audio_tmp[0]);
    for &value in &l_t_audio_tmp[1..] {
        l_temp = l_temp.max(value);
    }
    let mut temp = norm_l(l_temp);
    // Keep some Guard and do not Downscale (and do not upscale too much)
    temp = 0.max(sub(temp, SPECTRUM_RESCALE_Q_GUARD));
    temp = temp.min(MAX_Q_UPSCALING);
    // Reduce if 't_audio_fx_exp' is Q14 or more (AVQ Cod overflow with more than Q14 Input)
    temp = sub(temp, 0.max(sub(add(temp, t_audio_exp), MAX_AVQ_COD_Q_IN)));
    // Upscale and copy into 16 Bits 't_audio_fx'
    copy_scale_sig32_16(
        &l_t_audio_tmp,
        &mut t_audio[start..],
        N_BANDS_BWE_HR * WIDTH_NONTRANS_FREQ_COEF,
        temp,
    );
    // Adjust exponent of 't_audio_fx_exp'
    t_audio_exp = add(t_audio_exp, temp);

    // choose sub-bands to be quantized: find the subband with the min envelope
    let mut pos: usize = 0;
    for i in 1..N_BANDS_BWE_HR as usize {
        if sub(en_band[i], en_band[pos]) < 0 {
            pos = i;
        }
    }
    let min_env = en_band[pos];

    // decide the spectrum to be quantized
    let coded: i16;
    if sub(n_bits_total, NBITS_THRESH_BWE_HR) > 0 {
        coded = width as i16;
        t_audio_tmp[..width].copy_from_slice(&t_audio[start..start + width]);
    } else {
        // reorder the spectrum
        let pos = pos as i16;
        ind1 = add(shl(pos, 6), shl(shr(pos, 1), WIDTH_BAND_SHIFT));
        let first = ind1 as usize;
        t_audio_tmp[..first].copy_from_slice(&t_audio[start..start + first]);
        ind2 = add(pos, 1);
        ind2 = add(shl(ind2, 6), shl(shr(ind2, 1), WIDTH_BAND_SHIFT));
        let skip = ind2 as usize;
        let rest = width - skip;
        t_audio_tmp[first..first + rest]
            .copy_from_slice(&t_audio[start + skip..start + skip + rest]);
        coded = sub(add(ind1, width as i16), ind2);
    }

    // estimate energy of noncoded spectrum (14.4-20kHz)
    if sub(st.extl, SWB_BWE_HIGHRATE) != 0 {
        // st->extl == FB_BWE_HIGHRATE: 'en_noncoded /= (gain * min_env)'
        // Normalize 'L_en_noncoded_fx'
        let temp = norm_l(l_en_noncoded);
        l_en_noncoded = l_shl(l_en_noncoded, temp);
        en_noncoded_exp = add(en_noncoded_exp, temp);
        // Calc Divisor
        let mut l_temp = l_mult0(gain1, min_env);
        // Normalize Divisor
        let mut temp2 = norm_l(l_temp);
        l_temp = l_shl(l_temp, temp2);
        temp2 = sub(add(9, temp2), exp1); // Q9 for 'min_env_fx', 'exp1' for 'gain1'
        let j = invert16(round_word(l_temp), &mut temp2);
        l_temp = mult_32_16(l_en_noncoded, j);
        temp2 = add(temp2, en_noncoded_exp);
        // Put in Q16
        l_temp = l_shr(l_temp, temp2);
        // The reference also stores the noncoded energy it settles on (`L_en_noncoded_fx`,
        // `min_env` times the limit); nothing reads it afterwards, so only the index is kept.
        let ratio_index = if l_msu(l_temp, BWE_HR_NONTRANS_EN_LIMIT1_FX_Q15, 1) < 0 {
            1
        } else if l_msu(l_temp, BWE_HR_NONTRANS_EN_LIMIT2_FX_Q14, 2) > 0 {
            2
        } else if l_msu(l_temp, BWE_HR_NONTRANS_EN_LIMIT3_FX_Q15, 1) > 0 {
            3
        } else {
            0
        };
        push_indice(st, IND_HR_HF_GAIN, ratio_index, NBITS_HF_GAIN_BWE_HR);
        n_bits = sub(n_bits, NBITS_HF_GAIN_BWE_HR);
    }

    // AVQ coding (quantize normalized spectrum)
    let nsv = shr(coded, WIDTH_BAND_SHIFT);
    // t_audio_tmp has the same exponent as t_audio
    avq_cod(&t_audio_tmp, &mut x_norm, n_bits, nsv, t_audio_exp);
    avq_encmux(st, st.extl, &mut x_norm, &mut n_bits, nsv, &mut nq);

    // second stage coding
    if sub(n_bits, 9 + NBITS_GLOB_GAIN_BWE_HR) >= 0 && sum16(&nq, nsv) > 0 {
        swb_bwe_enc_hr_second_stage(
            st,
            t_audio,
            &t_audio_tmp,
            &x_norm,
            &nq,
            nsv,
            t_audio_exp,
            &mut n_bits,
        );
    }

    n_bits
}

/// The second stage coding of a non-transient frame: the not coded subbands and the first stage
/// residual of the coded ones (`nq` the first stage's codebook numbers), with a global gain of
/// their own.
#[allow(clippy::too_many_arguments)]
fn swb_bwe_enc_hr_second_stage(
    st: &mut EncoderState,
    t_audio: &mut [i16],
    t_audio_tmp: &[i16],
    x_norm: &[i16],
    nq: &[i16],
    nsv: i16,
    t_audio_exp: i16,
    n_bits: &mut i16,
) {
    let mut x_norm1 = [0i16; SUBVECTORS_MAX * (WIDTH_BAND as usize + 1)];
    let mut nq2 = [0i16; SUBVECTORS_MAX];
    let width_band = WIDTH_BAND as usize;
    let nsv_count = usize::try_from(nsv).unwrap_or(0);

    // select spectrum of the second stage coding
    let mut at = 0;
    for i in 0..nsv_count {
        if nq[i] == 0 {
            for j in 0..width_band {
                t_audio[at] = t_audio_tmp[i * width_band + j];
                at += 1;
            }
        }
    }
    let scale = shl(1, t_audio_exp);
    for i in 0..nsv_count {
        if nq[i] != 0 {
            for j in 0..width_band {
                let mut l_temp = l_deposit_l(t_audio_tmp[i * width_band + j]);
                l_temp = l_msu0(l_temp, scale, x_norm[i * width_band + j]);
                t_audio[at] = extract_l(l_temp);
                at += 1;
            }
        }
    }

    // calculate the number of subbands according to the rest bits
    let nsv2 = if sub(*n_bits, 396) > 0 {
        33
    } else {
        // Here what is achieved is an integer divide by 12 with truncation: nBits/12
        let mut nsv2 = mult(*n_bits, 2731);
        // But, we have imprecision of the fraction so correction is necessary. We crosscheck if
        // 'Nsv2' is either too high or too low. Finally, the result must satisfy: Nsv2 * 12 <=
        // nBits (Nsv2 is not too high) AND nBits - Nsv2 * 12 < 12 (Nsv2 is the highest divisor)
        let l_temp = l_msu0(l_deposit_l(*n_bits), 12, nsv2);
        if l_sub(l_temp, 12) >= 0 {
            nsv2 = add(nsv2, 1);
        }
        if l_temp < 0 {
            nsv2 = sub(nsv2, 1);
        }
        nsv2
    };

    // second stage global gain estimation and coding
    // Original Float Code: 'gain2 = (float)(16*sqrt( gain2 / (Nsv2*WIDTH_BAND) ))', or instead
    // 'gain2 = (float)sqrt( gain2 / (Nsv2*WIDTH_BAND) * 256) )'
    let l_tmp = l_mult0(nsv2, WIDTH_BAND);
    let (l_temp, temp2) = energy_autoscaled(t_audio, t_audio_exp, extract_l(l_tmp));
    let (l_temp, temp2) = sqrt_ratio(l_temp, temp2, l_tmp, 8 /* Log2 of 256 */);
    // Put in Q16 (31: 'L_temp' is already in Q31)
    let l_gain = l_shr(l_temp, sub(31 - 16, temp2));
    let mut gain2 = 0i16;
    let mut exp2 = 0i16;
    let ind1 = gain_quant(
        l_gain,
        &mut gain2,
        LG10_MIN_GLOB_GAIN_BWE_HR_Q14,
        LG10_MAX_GLOB_GAIN_BWE_HR_Q13,
        NBITS_GLOB_GAIN_BWE_HR,
        &mut exp2,
    );
    push_indice(st, IND_HR_GAIN, ind1 as u16, NBITS_GLOB_GAIN_BWE_HR);
    *n_bits = sub(*n_bits, NBITS_GLOB_GAIN_BWE_HR);

    // normalize with global gain
    let mut temp2 = sub(4, exp2); // 1/16
    let temp = invert16(gain2, &mut temp2);
    let nsv2_count = usize::try_from(nsv2).unwrap_or(0);
    for sample in &mut t_audio[..nsv2_count * width_band] {
        let l_tmp = l_shr(l_mult(temp, *sample), temp2);
        *sample = round_word(l_tmp);
    }
    avq_cod(t_audio, &mut x_norm1, *n_bits, nsv2, t_audio_exp);
    avq_encmux(st, st.extl, &mut x_norm1, n_bits, nsv2, &mut nq2);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::com::bitstream::reset_indices_enc;

    #[test]
    fn the_envelope_quantiser_picks_the_nearest_codevector_and_replaces_the_input() {
        let codebook: [i16; 6] = [0, 0, 100, 100, -50, 20];
        let mut x = [90i16, 110];
        assert_eq!(en_band_quant(&mut x, &codebook, 3), 1);
        assert_eq!(x, [100, 100]);
    }

    #[test]
    fn the_envelope_quantiser_keeps_the_first_of_equal_codevectors() {
        let codebook: [i16; 6] = [50, 50, 50, 50, 0, 0];
        let mut x = [50i16, 50];
        assert_eq!(en_band_quant(&mut x, &codebook, 3), 0);
        let mut far = [7i16, 7];
        assert_eq!(en_band_quant(&mut far, &codebook, 3), 2);
        assert_eq!(far, [0, 0]);
    }

    #[test]
    fn the_envelope_quantiser_searches_only_the_codevectors_it_is_given() {
        let codebook: [i16; 6] = [0, 0, 100, 100, 5, 5];
        let mut x = [5i16, 5];
        assert_eq!(en_band_quant(&mut x, &codebook, 2), 0);
        assert_eq!(x, [0, 0]);
    }

    /// The total width of the indices pushed since the list was reset.
    fn pushed_bits(st: &EncoderState) -> i32 {
        st.ind_list
            .iter()
            .filter(|indice| indice.nb_bits != -1)
            .map(|indice| i32::from(indice.nb_bits))
            .sum()
    }

    /// A frame of `frame` samples at `new_input_at`: a decaying tone, with a burst in the second
    /// half when `burst` is set (a transient), at the amplitude of `level`.
    fn encode(
        extl: i16,
        frame: i16,
        burst: bool,
        level: i16,
        unbits: i16,
    ) -> (Box<EncoderState>, i32) {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        st.extl = extl;
        st.last_extl = extl;
        st.energy_lt = 1 << 20;
        let at = 200;
        let mut seed: u32 = 12345;
        for index in 0..frame as usize {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let noise = ((seed >> 16) & 0x7fff) as i32 - 16384;
            let tone = ((index * 37) % 200) as i32 * 20 - 2000;
            let mut sample = (tone + noise / 8) * i32::from(level) / 1000;
            if burst && index > frame as usize / 2 && index < frame as usize / 2 + 40 {
                sample = noise * i32::from(level) / 300;
            }
            st.input_buff[at + index] = sample.clamp(-32768, 32767) as i16;
        }
        swb_bwe_enc_hr(&mut st, at, 3, frame, 1, unbits);
        let bits = pushed_bits(&st);
        (st, bits)
    }

    #[test]
    fn every_bit_of_the_extension_budget_is_written() {
        // 320 bits of the extension layer plus the AVQ bits the core left unused
        let mut flags = Vec::new();
        for (extl, frame, burst, level, unbits) in [
            (SWB_BWE_HIGHRATE, 640, false, 1000, 0),
            (SWB_BWE_HIGHRATE, 640, false, 4000, 37),
            (SWB_BWE_HIGHRATE, 640, true, 1000, 0),
            (SWB_BWE_HIGHRATE, 640, true, 4000, 80),
            (FB_BWE_HIGHRATE, 960, false, 1000, 10),
            (FB_BWE_HIGHRATE, 960, true, 3000, 0),
            (SWB_BWE_HIGHRATE, 640, false, 0, 5),
        ] {
            let (st, bits) = encode(extl, frame, burst, level, unbits);
            assert_eq!(
                bits,
                320 + i32::from(unbits),
                "extl {extl} burst {burst} level {level}"
            );
            flags.push(st.ind_list[IND_HR_IS_TRANSIENT as usize].value);
        }
        assert!(
            flags.contains(&0) && flags.contains(&1),
            "both branches are coded: {flags:?}"
        );
    }

    #[test]
    fn the_memories_of_another_technology_are_dropped() {
        // The same frame after an HQ core frame (stale MDCT memory) and after an ACELP frame with a
        // clean memory codes the same: the HQ core's memory is not the extension's.
        let frame = |last_core: i16, stale: i16| {
            let mut st = Box::new(EncoderState::zeroed());
            reset_indices_enc(&mut st);
            st.extl = SWB_BWE_HIGHRATE;
            st.last_extl = SWB_BWE_HIGHRATE;
            st.last_core = last_core;
            st.energy_lt = 1 << 20;
            st.l_old_wtda_swb.fill(stale);
            st.q_old_wtda = if stale == 0 { 0 } else { 5 };
            for index in 0..640usize {
                st.input_buff[100 + index] = ((index * 91) % 1500) as i16 - 700;
            }
            swb_bwe_enc_hr(&mut st, 100, 3, 640, 1, 20);
            st
        };
        let after_hq = frame(HQ_CORE, 4000);
        let clean = frame(0, 0);
        let pushed = |st: &EncoderState| -> Vec<(u16, i16)> {
            st.ind_list
                .iter()
                .filter(|indice| indice.nb_bits != -1)
                .map(|indice| (indice.value, indice.nb_bits))
                .collect()
        };
        assert_eq!(pushed(&after_hq), pushed(&clean));
        assert_eq!(after_hq.q_old_wtda, clean.q_old_wtda);
        // without the reset the stale memory leaks into the frame
        let stale = frame(0, 4000);
        assert_ne!(pushed(&stale), pushed(&clean));
    }
}
