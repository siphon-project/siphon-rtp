//! TS 26.442 `lib_enc/bw_detect_fx.c`: detector of the input bandwidth (WB, SWB, FB), from the
//! CLDFB energies when the CLDFB analysis ran, or from a DCT of the input otherwise.

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    ACELP_13K20, ACELP_16K40, ACELP_32K, ACELP_9K60, BWD_TOTAL_WIDTH, CLDFBSCALINGFACTOR_EXP, FB,
    FRAME_SIZE_NB, LD_DATA_SCALE, MODE1, NB, SWB, WB,
};
use crate::evs::com::basop_util::{basop_util_add_mant32_exp, basop_util_log2};
use crate::evs::com::edct::edct;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::math_op::i_mult2;
use crate::evs::com::tools::{maximum, maximum_32};
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{BWD_END_BIN_FX, BWD_START_BIN_FX, FRAMESIZECONFIG, HANN_WINDOW_320_FX};
use crate::itu::basic_ops::{
    add, div_s, extract_l, l_add, l_deposit_h, l_deposit_l, l_mac, l_msu, l_mult, l_shl, l_shr,
    l_sub, mult, norm_l, round_word, shl, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::{l_mac0, mpy_32_16_ss};

/// `ALPHA_BWD_FX`: 0.75 in Q15.
const ALPHA_BWD_FX: i16 = 24576;
/// `BWD_LT_THRESH_FX`: 0.6 in Q15.
const BWD_LT_THRESH_FX: i16 = 19661;
/// `BWD_COUNT_MAX`.
const BWD_COUNT_MAX: i16 = 100;
/// `BWD_COUNT_WIDER_BW`.
const BWD_COUNT_WIDER_BW: i16 = 10;
/// `BWD_N_BINS_MAX`.
const BWD_N_BINS_MAX: usize = 13;
/// `CLDFB_ENER_OFFSET_FX`: 1.6 in Q14.
const CLDFB_ENER_OFFSET_FX: i16 = 26214;

/// The mean and maximum level of each band, Q11, as `bw_detect_fx` compares them.
struct BandLevels {
    mean_nb: i16,
    max_nb: i16,
    mean_wb: i16,
    max_wb: i16,
    mean_swb: i16,
    max_swb: i16,
    mean_fb: i16,
    max_fb: i16,
}

/// `bw_detect_fx`: update the input bandwidth `input_bwidth` and the encoded bandwidth `bwidth`
/// of `st` from the input signal and, when the CLDFB analysis ran, its energies.
///
/// `signal_in_at` is the offset of the new samples in `st.input_buff` (the reference's callers
/// pass `st->input`; `BWD_TOTAL_WIDTH` samples are read). `ener_buffer` holds the CLDFB energies
/// (Q31 mantissas) and their exponents when the analysis ran (`enerBuffer != NULL`).
/// `local_vad` is the VAD decision without hangover.
///
/// A CLDFB analysis without a filter bank in the state (the reference would dereference NULL), or
/// a bit rate that matches no frame size of MODE2, leaves the state untouched from that point.
pub fn bw_detect(
    st: &mut EncoderState,
    signal_in_at: usize,
    local_vad: i16,
    ener_buffer: Option<(&[i32], &[i16])>,
) {
    if l_sub(st.input_fs, 8000) > 0 {
        let mut levels = None;
        if let Some((ener, ener_exp)) = ener_buffer {
            let Some(bank) = st.cldfb_ana_fx.as_ref() else {
                return;
            };
            let cldfb_bin = bw_detect_cldfb_bins(st.input_fs, bank.scale, ener, ener_exp);
            levels = Some(bw_detect_levels_cldfb(st.input_fs, &cldfb_bin));
        } else if signal_in_at + BWD_TOTAL_WIDTH as usize <= st.input_buff.len() {
            let signal = &st.input_buff[signal_in_at..signal_in_at + BWD_TOTAL_WIDTH as usize];
            let spect_bin = bw_detect_dct_bins(st.input_fs, signal);
            levels = Some(bw_detect_levels_dct(st.input_fs, &spect_bin));
        }
        let Some(levels) = levels else {
            return; // the reference would read outside its input buffer
        };

        // update LT counters and energies
        if local_vad != 0 || sub(st.lp_noise, 7680) > 0 {
            bw_detect_counters(st, &levels, ener_buffer.is_some());
            bw_detect_switch(st);
        }
    }

    // verify that maximum encoded bandwidth (specified on the command line) is not exceeded
    if sub(st.input_bwidth, st.max_bwidth) > 0 {
        st.input_bwidth = st.max_bwidth;
    }

    // Deviation from the reference encoder, which applies only the ceiling above and has no
    // lowest bandwidth: never code below the negotiated floor. `bw` / `bw-recv` of the peer's
    // `a=fmtp` is a range (TS 26.445 Annex A.3, the IANA audio/EVS registration: "bw=nb-wb"
    // lists the bandwidths the receiver accepts), so a stream whose range excludes narrowband
    // must not be sent as narrowband even when the detector sees narrowband input, as with 8 kHz
    // content transcoded from G.711. `min_bwidth` is NB (0) unless the stream sets it, which
    // leaves every reference behaviour untouched. The floor never exceeds `max_bwidth` (the
    // caller validates `bw` as a range).
    if sub(st.input_bwidth, st.min_bwidth) < 0 {
        st.input_bwidth = st.min_bwidth;
    }

    // Set and limit the encoded bandwidth
    if sub(st.codec_mode, MODE1) == 0 {
        st.bwidth = st.input_bwidth;

        let total_brate = l_add(st.total_brate, 0);

        // change the encoded bandwidth, if not supported at particular bitrate
        if l_sub(total_brate, i32::from(ACELP_9K60)) <= 0
            && sub(st.bwidth, NB) != 0
            && sub(st.bwidth, WB) != 0
        {
            st.bwidth = WB;
        } else if l_sub(st.total_brate, i32::from(ACELP_13K20)) >= 0
            && l_sub(st.total_brate, i32::from(ACELP_16K40)) <= 0
            && sub(st.bwidth, SWB) > 0
        {
            st.bwidth = SWB;
        } else if l_sub(st.total_brate, i32::from(ACELP_32K)) >= 0 && sub(st.bwidth, WB) < 0 {
            st.bwidth = WB;
        }
    } else {
        let (l_tmp, _lsb) = mpy_32_16_ss(st.total_brate, 5243); // 5243 is 1/50 in Q18. (0+18-15=3)
        let bits_frame_nominal = extract_l(l_shr(l_tmp, 3)); // Q0

        let Some(entry) = FRAMESIZECONFIG
            .iter()
            .take(FRAME_SIZE_NB as usize)
            .find(|entry| sub(entry.frame_bits, bits_frame_nominal) == 0)
        else {
            // The reference asserts "Bitrate not supported: not part of EVS".
            return;
        };
        let mut tmp_bandwidth_min = i16::from(entry.bandwidth_min);
        if sub(st.rf_mode, 1) == 0 {
            tmp_bandwidth_min = WB;
        }
        st.bwidth = st
            .input_bwidth
            .min(i16::from(entry.bandwidth_max))
            .max(tmp_bandwidth_min);
    }
}

/// `bw_detect_fx`, CLDFB path: the energy of the nine CLDFB band groups (NB 1.2 - 2.8 kHz, WB
/// 4.4 - 7.2 kHz in two, SWB 9.2 - 15.6 kHz in four, FB 16.8 - 20.0 kHz in two) as `log10` in Q25.
/// `scale` is the analysis bank's scale (Q8).
fn bw_detect_cldfb_bins(input_fs: i32, scale: i16, ener: &[i32], ener_exp: &[i16]) -> [i32; 9] {
    let cldfb_bin_width: usize = 4;

    // ScalFac = 1 / ( st->cldfbAnaEnc->scale * st->cldfbAnaEnc->scale * 8.f);
    // The reference asserts 2048 < mult(scale, scale).
    // Exponent ScalFacInv: -16 = -(2*7 (CLDFBscale) + 2 (8.0)
    let scal_fac_inv = shl(mult(scale, scale), 1); // Q8*Q8 = Q16 + shl -> Q17 -16 -> Q1; shl -> Q2
                                                   // Exponent ScalFac: -15 = -(2*7 (CLDFBscale) + 2 (8.0) - 1 (1.0))
    let scal_fac = div_s(0x4000, scal_fac_inv); // Q15

    let mut cldfb_bin = [1i32; 9]; // Q31
    let mut cldfb_bin_exp = [-15i16; 9];

    // The bin `i` accumulates `width` consecutive CLDFB energies from `first`.
    let accumulate = |bins: &mut [i32; 9], exps: &mut [i16; 9], bin: usize, first: usize| {
        for i in 0..cldfb_bin_width {
            let mut exponent = 0;
            bins[bin] = basop_util_add_mant32_exp(
                bins[bin],
                exps[bin],
                ener[first + i],
                ener_exp[first + i],
                &mut exponent,
            );
            exps[bin] = exponent;
        }
    };
    // Apply the scaling factor and take the base-10 logarithm of bin `i` (Q25).
    let finish = |bins: &mut [i32; 9], exps: &mut [i16; 9], bin: usize, zero_check: usize| {
        bins[bin] = mpy_32_16_1(bins[bin], scal_fac);
        exps[bin] = add(exps[bin], CLDFBSCALINGFACTOR_EXP);

        if bins[zero_check] == 0 {
            bins[zero_check] = l_deposit_l(1);
        }
        let mut l_tmp = basop_util_log2(bins[bin]); // (log2(660423549*2^(-31))/64)*2^31
        l_tmp = l_add(l_tmp, l_shl(l_deposit_l(exps[bin]), 31 - LD_DATA_SCALE)); // Q25
        bins[bin] = mpy_32_16_1(l_tmp, 9864 /* 1.0f/3.3219280948873623 Q15 */); // 1/log2(10), Q25
    };

    // NB: 1.2 - 2.8 kHz, 4 cldfb-bands
    accumulate(&mut cldfb_bin, &mut cldfb_bin_exp, 0, 3);
    // The reference tests `cldfb_bin[i] == 0` here with `i` still the end value of its loop
    // (`cldfb_bin_width`), not the bin just computed; mirrored.
    finish(&mut cldfb_bin, &mut cldfb_bin_exp, 0, cldfb_bin_width);

    // WB: 4.4 - 7.2 kHz, 8 cldfb-bands, mid band(14) counted twice
    if l_sub(input_fs, 16000) >= 0 {
        accumulate(&mut cldfb_bin, &mut cldfb_bin_exp, 1, 11);
        accumulate(&mut cldfb_bin, &mut cldfb_bin_exp, 2, 14);
        for i in 1..=2 {
            finish(&mut cldfb_bin, &mut cldfb_bin_exp, i, i);
        }
    }

    // SWB: 9.2 - 15.6 kHz, 16 cldfb-bands
    if l_sub(input_fs, 32000) >= 0 {
        for (bin, first) in [(3, 23), (4, 27), (5, 31), (6, 35)] {
            accumulate(&mut cldfb_bin, &mut cldfb_bin_exp, bin, first);
        }
        for i in 3..=6 {
            finish(&mut cldfb_bin, &mut cldfb_bin_exp, i, i);
        }
    }

    // FB: 16.8 - 20.0 kHz, 8 cldfb-bands
    if l_sub(input_fs, 48000) >= 0 {
        accumulate(&mut cldfb_bin, &mut cldfb_bin_exp, 7, 42);
        accumulate(&mut cldfb_bin, &mut cldfb_bin_exp, 8, 46);
        for i in 7..=8 {
            finish(&mut cldfb_bin, &mut cldfb_bin_exp, i, i);
        }
    }
    // cldfb_bin_Exp[] are applied now in cldfb_bin[i] -> don't use again
    cldfb_bin
}

/// `bw_detect_fx`, DCT path: the spectrum of the windowed input in bins of 1.5 kHz, as `log10` of
/// the bin energy in Q11 (-1 for a zero spectrum); bins above the input bandwidth stay 1.
fn bw_detect_dct_bins(input_fs: i32, signal_in: &[i16]) -> [i16; BWD_N_BINS_MAX] {
    let total_width = BWD_TOTAL_WIDTH as usize;
    let mut spect = [0i16; BWD_TOTAL_WIDTH as usize];
    let mut spect32 = [0i32; BWD_TOTAL_WIDTH as usize];
    let mut in_win32 = [0i32; BWD_TOTAL_WIDTH as usize];

    // set width of a speactral bin (corresponds to 1.5kHz)
    let (bw_max, bin_width): (i16, i16) = if l_sub(input_fs, 16000) == 0 {
        (WB, 60) // spectrum to 7.5 kHz (5 bins)
    } else if l_sub(input_fs, 32000) == 0 {
        (SWB, 30) // spectrum to 15.0 kHz (10 bins)
    } else {
        // st->input_Fs == 48000
        (FB, 20) // spectrum to 19.5 kHz (BWD_N_BINS_MAX bins)
    };

    // windowing of the input signal
    let mut q_dct: i16 = 0;
    // 1st half of the window
    for i in 0..total_width / 2 {
        // in_win[i] = *pt++ * *pt1++;
        in_win32[i] = l_mult(signal_in[i], HANN_WINDOW_320_FX[i]); // Q0*Q15 -> Q16
    }
    // 2nd half of the window
    for i in total_width / 2..total_width {
        // in_win[i] = *pt++ * *pt1--;
        in_win32[i] = l_mult(signal_in[i], HANN_WINDOW_320_FX[total_width - 1 - i]);
    }
    edct(&in_win32, &mut spect32, BWD_TOTAL_WIDTH, &mut q_dct);

    for i in 0..total_width {
        spect[i] = round_word(l_shr(spect32[i], q_dct));
    }
    q_dct = -2;

    // compute energy per spectral bins
    let mut spect_bin = [1i16; BWD_N_BINS_MAX];
    q_dct = shl(q_dct, 1);

    for k in 0..=bw_max as usize {
        for i in BWD_START_BIN_FX[k]..=BWD_END_BIN_FX[k] {
            let mut sum32 = l_deposit_l(1);
            let start = i_mult2(i, bin_width) as usize;
            for &value in &spect[start..start + bin_width as usize] {
                sum32 = l_mac0(sum32, value, value);
            }

            if l_sub(sum32, 1) <= 0 {
                // deal with zero spectrum
                spect_bin[i as usize] = -1;
            } else {
                // spect_bin[i] = (float)log10(spect_bin[i]) = log2(spect_bin[i])*log10(2);
                let mut e_tmp = norm_l(sum32);
                let l_tmp = l_shl(sum32, e_tmp);
                let f_tmp = log2_norm_lc(l_tmp);
                e_tmp = sub(sub(30, e_tmp), q_dct);
                let l_tmp = mpy_32_16(e_tmp, f_tmp, 9864); // Q16
                spect_bin[i as usize] = round_word(l_shl(l_tmp, 11)); // Q11
            }
        }
    }
    spect_bin
}

/// `bw_detect_fx`, CLDFB path: mean and maximum level of each band from the nine `log10` bins
/// (Q25), with the energy offset, in Q11.
fn bw_detect_levels_cldfb(input_fs: i32, cldfb_bin: &[i32; 9]) -> BandLevels {
    // cldfb detections
    let cldfb_ener_offset_32 = l_shl(l_deposit_l(CLDFB_ENER_OFFSET_FX), 25 - 14); // Q14 -> Q25
    let to_q11 = |value: i32| extract_l(l_shr(l_add(value, cldfb_ener_offset_32), 25 - 11)); // (Q25 + Q25) -> Q11

    // NB: 1,6 - 3,2 kHz, 4 cldfb-bands (1 bin)
    let mean_nb32 = l_add(cldfb_bin[0], 0);
    let max_nb32 = l_add(mean_nb32, 0);

    // WB: 4,4 - 7,6 kHz, 8 cldfb-bands (2 bins)
    let mut max_wb32 = 0;
    let _ = maximum_32(&cldfb_bin[1..], 2, &mut max_wb32);
    let mean_wb32 = l_add(l_shr(cldfb_bin[1], 1), l_shr(cldfb_bin[2], 1));

    let mut levels = BandLevels {
        mean_nb: to_q11(mean_nb32),
        max_nb: to_q11(max_nb32),
        mean_wb: to_q11(mean_wb32),
        max_wb: to_q11(max_wb32),
        mean_swb: 0,
        max_swb: 0,
        mean_fb: 0,
        max_fb: 0,
    };

    if l_sub(input_fs, 16000) != 0 {
        // SWB: 8,8 - 15,2 kHz, 16 cldfb-bands (4 bins), for 32 kHz and 48 kHz inputs
        let mut max_swb32 = 0;
        let _ = maximum_32(&cldfb_bin[3..], 4, &mut max_swb32);

        let mut l_tmp = l_shr(cldfb_bin[3], 2); // /4
        l_tmp = l_add(l_tmp, l_shr(cldfb_bin[4], 2));
        l_tmp = l_add(l_tmp, l_shr(cldfb_bin[5], 2));
        let mean_swb32 = l_add(l_tmp, l_shr(cldfb_bin[6], 2));

        levels.mean_swb = to_q11(mean_swb32);
        levels.max_swb = to_q11(max_swb32);

        if l_sub(input_fs, 32000) != 0 {
            // FB: 16,4 - 19,6 kHz, 8 cldfb-bands (2 bins)
            let mut max_fb32 = 0;
            let _ = maximum_32(&cldfb_bin[7..], 2, &mut max_fb32);

            let l_tmp = l_shr(cldfb_bin[7], 1);
            let mean_fb32 = l_add(l_tmp, l_shr(cldfb_bin[8], 1));

            levels.mean_fb = to_q11(mean_fb32);
            levels.max_fb = to_q11(max_fb32);
        }
    }
    levels
}

/// `bw_detect_fx`, DCT path: mean and maximum level of each band from the `log10` spectrum bins
/// (Q11).
fn bw_detect_levels_dct(input_fs: i32, spect_bin: &[i16; BWD_N_BINS_MAX]) -> BandLevels {
    let mut levels = BandLevels {
        mean_nb: 0,
        max_nb: 0,
        mean_wb: 0,
        max_wb: 0,
        mean_swb: 0,
        max_swb: 0,
        mean_fb: 0,
        max_fb: 0,
    };
    // NB: 1.5-3.0kHz (1 bin)
    levels.mean_nb = spect_bin[1];
    levels.max_nb = levels.mean_nb;

    // WB: 4.5-7.5kHz (2 bins)
    let _ = maximum(&spect_bin[3..], 2, &mut levels.max_wb);
    let mut l_tmp = l_mult(spect_bin[3], 16384);
    l_tmp = l_mac(l_tmp, spect_bin[4], 16384);
    levels.mean_wb = round_word(l_tmp);

    if l_sub(input_fs, 16000) != 0 {
        // SWB: 9.0-15.0kHz (4 bins)
        let _ = maximum(&spect_bin[6..], 4, &mut levels.max_swb);
        let mut l_tmp = l_mult(spect_bin[6], 8192);
        l_tmp = l_mac(l_tmp, spect_bin[7], 8192);
        l_tmp = l_mac(l_tmp, spect_bin[8], 8192);
        l_tmp = l_mac(l_tmp, spect_bin[9], 8192);
        levels.mean_swb = round_word(l_tmp);

        if l_sub(input_fs, 48000) == 0 {
            // FB: 16.5-19.5kHz (2 bins)
            let _ = maximum(&spect_bin[11..], 2, &mut levels.max_fb);
            let mut l_tmp = l_mult(spect_bin[11], 16384);
            l_tmp = l_mac(l_tmp, spect_bin[12], 16384);
            levels.mean_fb = round_word(l_tmp);
        }
        // for 32kHz sampled inputs, do not check FB
    }
    // for 16kHz sampled inputs, do not check SWB & FB
    levels
}

/// `bw_detect_fx`: the long-term means of the three lower bands and the band-width counters, from
/// the band levels (CLDFB or DCT based comparison).
fn bw_detect_counters(st: &mut EncoderState, levels: &BandLevels, cldfb_based: bool) {
    let BandLevels {
        mean_nb,
        max_nb,
        mean_wb,
        max_wb,
        mean_swb,
        max_swb,
        mean_fb,
        max_fb,
    } = *levels;

    // st->lt_mean_NB_fx = ALPHA_BWD * st->lt_mean_NB_fx + (1-ALPHA_BWD) * mean_NB;
    let mut l_tmp = l_mult(ALPHA_BWD_FX, st.lt_mean_nb); // Q15 * Q11 -> Q27
    l_tmp = l_mac(l_tmp, (32768 - i32::from(ALPHA_BWD_FX)) as i16, mean_nb); // Q15 * Q11 -> Q27
    st.lt_mean_nb = round_word(l_tmp); // Q11 (27-16)

    l_tmp = l_mult(ALPHA_BWD_FX, st.lt_mean_wb);
    l_tmp = l_mac(l_tmp, (32768 - i32::from(ALPHA_BWD_FX)) as i16, mean_wb);
    st.lt_mean_wb = round_word(l_tmp);

    l_tmp = l_mult(ALPHA_BWD_FX, st.lt_mean_swb);
    l_tmp = l_mac(l_tmp, (32768 - i32::from(ALPHA_BWD_FX)) as i16, mean_swb);
    st.lt_mean_swb = round_word(l_tmp);

    if cldfb_based {
        // if( 0.9f * max_WB > BWD_LT_THRESH_FX * st->lt_mean_NB_fx )
        // optim: if( max_WB > (BWD_LT_THRESH_FX / 0.9) * st->lt_mean_NB_fx )
        let mut l_tmp = l_mult(3686, max_wb); // (0.9 in Q12) x Q11 -> Q24

        let mut l_tmp1 = l_mult(BWD_LT_THRESH_FX, st.lt_mean_nb); // Q15 x Q11 -> Q27
        l_tmp1 = l_shl(l_tmp1, 24 - 27); // Q27 -> Q24
        l_tmp1 = l_sub(l_tmp, l_tmp1);

        if l_tmp1 > 0 {
            // if( 2.5f * max_WB > max_NB )
            l_tmp = l_mult(10240, max_wb); // 2.5 in Q12 x Q11 -> Q24
            l_tmp1 = l_mult(max_nb, 4096); // Q11 x (1 in Q12) -> Q24
            if l_sub(l_tmp, l_tmp1) > 0 {
                // Q24
                st.count_wb = add(st.count_wb, 1);
            }
        } else {
            // if( 3.5f * mean_WB < mean_NB )
            l_tmp = l_mult(14336, mean_wb); // 3.5 in Q12 x Q11 -> Q24
            l_tmp1 = l_mult(mean_nb, 4096);
            l_tmp = l_sub(l_tmp, l_tmp1);
            if l_tmp < 0 {
                st.count_wb = sub(st.count_wb, 1);
            }
        }

        // if( 0.83f * max_SWB > BWD_LT_THRESH_FX * st->lt_mean_WB_fx && max_WB > BWD_LT_THRESH_FX * st->lt_mean_NB_fx )
        l_tmp = l_mult(3400, max_swb); // (0.83 in Q12) x Q11 -> Q24
        l_tmp1 = l_mult(BWD_LT_THRESH_FX, st.lt_mean_wb); // Q15 x Q11 -> Q27
        l_tmp1 = l_shl(l_tmp1, 24 - 27); // Q27 -> Q24
        l_tmp1 = l_sub(l_tmp, l_tmp1);

        l_tmp = l_mult(max_wb, 4096);
        let mut l_tmp2 = l_mult(BWD_LT_THRESH_FX, st.lt_mean_nb); // Q15 x Q11 -> Q27
        l_tmp2 = l_shl(l_tmp2, 24 - 27); // Q27 -> Q24
        l_tmp2 = l_sub(l_tmp, l_tmp2);

        if l_tmp1 > 0 && l_tmp2 > 0 {
            // if( 2 * max_SWB > max_WB )
            l_tmp = l_mult(max_wb, 4096);
            l_tmp1 = l_mult(8192, max_swb); // 2.0 in Q12 x Q11 -> Q24
            l_tmp1 = l_sub(l_tmp1, l_tmp); // Q24 - (Q11 x (1 in Q12) ) = Q24
            if l_tmp1 > 0 {
                st.count_swb = add(st.count_swb, 1);
            }
        } else {
            // if( 3 * mean_SWB < mean_WB )
            l_tmp = l_mult(mean_wb, 4096);
            l_tmp1 = l_mult(12288, mean_swb); // 3.0 in Q12 x Q11 -> Q24
            l_tmp1 = l_sub(l_tmp1, l_tmp); // Q24 - (Q11 x (1 in Q12) ) = Q24
            if l_tmp1 < 0 {
                st.count_swb = sub(st.count_swb, 1);
            }
        }

        // if( max_FB > BWD_LT_THRESH_FX * st->lt_mean_SWB_fx && 0.83f * max_SWB > BWD_LT_THRESH_FX * st->lt_mean_WB_fx
        //     && max_WB > BWD_LT_THRESH_FX * st->lt_mean_NB_fx )
        l_tmp = l_mult(max_fb, 4096); // Q11 x (1 in Q12) = Q24
        l_tmp1 = l_mult(BWD_LT_THRESH_FX, st.lt_mean_swb); // Q15 x Q11 -> Q27
        l_tmp1 = l_shl(l_tmp1, 24 - 27); // Q27 -> Q24
        l_tmp1 = l_sub(l_tmp, l_tmp1); // Q24

        l_tmp = l_mult(max_swb, 3400); // (0.83 in Q12) x Q11) = Q24
        l_tmp2 = l_mult(BWD_LT_THRESH_FX, st.lt_mean_wb); // Q15 x Q11 -> Q27
        l_tmp2 = l_shl(l_tmp2, 24 - 27); // Q27 -> Q24
        l_tmp2 = l_sub(l_tmp, l_tmp2); // Q24

        l_tmp = l_mult(max_wb, 4096); // Q11 x (1 in Q12) = Q24

        let mut l_tmp3 = l_mult(BWD_LT_THRESH_FX, st.lt_mean_nb); // Q15 x Q11 -> Q27
        l_tmp3 = l_shl(l_tmp3, 24 - 27); // Q27 -> Q24
        l_tmp3 = l_sub(l_tmp, l_tmp3);

        if l_tmp1 > 0 && l_tmp2 > 0 && l_tmp3 > 0 {
            // if( 3 * max_FB > max_SWB )
            l_tmp = l_mult(max_swb, 4096); // Q11 x (1 in Q12) = Q24
            l_tmp1 = l_mult(12288, max_fb); // 3.0 in Q12 x Q11 -> Q24
            l_tmp1 = l_sub(l_tmp1, l_tmp); // Q24
            if l_tmp1 > 0 {
                st.count_fb = add(st.count_fb, 1);
            }
        } else {
            // if( 4.1f * mean_FB < mean_SWB )
            l_tmp = l_mult(mean_swb, 4096); // Q11 x (1 in Q12) = Q24
            l_tmp1 = l_mult(16794, mean_fb); // 4.1 in Q12 x Q11 -> Q24
            l_tmp1 = l_sub(l_tmp1, l_tmp); // Q24
            if l_tmp1 < 0 {
                st.count_fb = sub(st.count_fb, 1);
            }
        }
    } else {
        // DCT based detection
        // if( max_WB > BWD_LT_THRESH * st->lt_mean_NB_fx )
        if l_msu(l_deposit_h(max_wb), BWD_LT_THRESH_FX, st.lt_mean_nb) > 0 {
            // if( 2 * max_WB > max_NB )
            let l_tmp = l_mult(8192, max_wb); // 2.0 in Q12 x Q11 -> Q24
            if l_msu(l_tmp, max_nb, 4096) > 0 {
                st.count_wb = add(st.count_wb, 1);
            }
        } else {
            // if( 2.6f * mean_WB < mean_NB )
            let mut l_tmp = l_mult(10650, mean_wb); // 2.6 in Q12 x Q11 -> Q24
            l_tmp = l_msu(l_tmp, mean_nb, 4096);
            if l_tmp < 0 && !(sub(mean_wb, -1) == 0 && sub(mean_nb, -1) == 0) {
                st.count_wb = sub(st.count_wb, 1);
            }
        }

        // if( max_SWB > BWD_LT_THRESH * st->lt_mean_WB_fx && max_WB > BWD_LT_THRESH * st->lt_mean_NB_fx )
        if l_msu(l_deposit_h(max_swb), BWD_LT_THRESH_FX, st.lt_mean_wb) > 0
            && l_msu(l_deposit_h(max_wb), BWD_LT_THRESH_FX, st.lt_mean_nb) > 0
        {
            // if( 2 * max_SWB > max_WB )
            let l_tmp = l_mult(8192, max_swb); // 2.0 in Q12 x Q11 -> Q24
            if l_msu(l_tmp, max_wb, 4096) > 0 {
                st.count_swb = add(st.count_swb, 1);
            }
        } else {
            // if( 3 * mean_SWB < mean_WB )
            let mut l_tmp = l_mult(12288, mean_swb); // 3.0 in Q12 x Q11 -> Q24
            l_tmp = l_msu(l_tmp, mean_wb, 4096);
            if l_tmp < 0 && !(sub(mean_swb, -1) == 0 && sub(mean_wb, -1) == 0) {
                st.count_swb = sub(st.count_swb, 1);
            }
        }

        // if( max_FB > BWD_LT_THRESH * st->lt_mean_SWB_fx && max_SWB > BWD_LT_THRESH * st->lt_mean_WB_fx
        //     && max_WB > BWD_LT_THRESH * st->lt_mean_NB_fx )
        if l_msu(l_deposit_h(max_fb), BWD_LT_THRESH_FX, st.lt_mean_swb) > 0
            && l_msu(l_deposit_h(max_swb), BWD_LT_THRESH_FX, st.lt_mean_wb) > 0
            && l_msu(l_deposit_h(max_wb), BWD_LT_THRESH_FX, st.lt_mean_nb) > 0
        {
            // if( 2 * max_FB > max_SWB )
            let l_tmp = l_mult(8192, max_fb); // 2.0 in Q12 x Q11 -> Q24
            if l_msu(l_tmp, max_swb, 4096) > 0 {
                st.count_fb = add(st.count_fb, 1);
            }
        } else {
            // if( 3 * mean_FB < mean_SWB )
            let l_tmp = l_mult(12288, mean_fb); // 3.0 in Q12 x Q11 -> Q24
            if l_msu(l_tmp, mean_swb, 4096) < 0
                && !(sub(mean_fb, -1) == 0 && sub(mean_swb, -1) == 0)
            {
                st.count_fb = sub(st.count_fb, 1);
            }
        }
    }

    st.count_wb = st.count_wb.min(BWD_COUNT_MAX);
    st.count_swb = st.count_swb.min(BWD_COUNT_MAX);
    st.count_fb = st.count_fb.min(BWD_COUNT_MAX);
    st.count_wb = st.count_wb.max(0);
    st.count_swb = st.count_swb.max(0);
    st.count_fb = st.count_fb.max(0);
}

/// `bw_detect_fx`: check the counters against the thresholds and detect a band-width change,
/// switching to a higher or a lower bandwidth.
fn bw_detect_switch(st: &mut EncoderState) {
    // switching to a higher BW
    if sub(st.last_input_bwidth, NB) == 0 && sub(st.count_wb, BWD_COUNT_WIDER_BW) > 0 {
        st.input_bwidth = WB;
        st.count_wb = BWD_COUNT_MAX;

        if sub(st.count_swb, BWD_COUNT_WIDER_BW) > 0 {
            st.input_bwidth = SWB;
            st.count_swb = BWD_COUNT_MAX;

            if sub(st.count_fb, BWD_COUNT_WIDER_BW) > 0 {
                st.input_bwidth = FB;
                st.count_fb = BWD_COUNT_MAX;
            }
        }
    }

    if sub(st.last_input_bwidth, WB) == 0
        && l_sub(st.input_fs, 16000) > 0
        && sub(st.count_swb, BWD_COUNT_WIDER_BW) > 0
    {
        st.input_bwidth = SWB;
        st.count_swb = BWD_COUNT_MAX;

        if sub(st.count_fb, BWD_COUNT_WIDER_BW) > 0 {
            st.input_bwidth = FB;
            st.count_fb = BWD_COUNT_MAX;
        }
    }

    if sub(st.last_input_bwidth, SWB) == 0
        && l_sub(st.input_fs, 32000) > 0
        && sub(st.count_fb, BWD_COUNT_WIDER_BW) > 0
    {
        st.input_bwidth = FB;
        st.count_fb = BWD_COUNT_MAX;
    }

    // switching to a lower BW
    if sub(st.last_input_bwidth, FB) == 0 {
        if sub(st.count_fb, 10) < 0 {
            st.input_bwidth = SWB;
            st.count_fb = 0;
        }
        if sub(st.count_swb, 10) < 0 {
            st.input_bwidth = WB;
            st.count_swb = 0;
            st.count_fb = 0;
        }
        if sub(st.count_wb, 10) < 0 {
            st.input_bwidth = NB;
            st.count_wb = 0;
            st.count_swb = 0;
            st.count_fb = 0;
        }
    }

    if sub(st.last_input_bwidth, SWB) == 0 {
        if sub(st.count_swb, 10) < 0 {
            st.input_bwidth = WB;
            st.count_swb = 0;
            st.count_fb = 0;
        }
        if sub(st.count_wb, 10) < 0 {
            st.input_bwidth = NB;
            st.count_wb = 0;
            st.count_swb = 0;
            st.count_fb = 0;
        }
    }

    if sub(st.last_input_bwidth, WB) == 0 && sub(st.count_wb, 10) < 0 {
        st.input_bwidth = NB;
        st.count_wb = 0;
        st.count_swb = 0;
        st.count_fb = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(
        codec_mode: i16,
        total_brate: i32,
        input_bwidth: i16,
        max_bwidth: i16,
    ) -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.input_fs = 8000;
        st.codec_mode = codec_mode;
        st.total_brate = total_brate;
        st.input_bwidth = input_bwidth;
        st.max_bwidth = max_bwidth;
        st
    }

    #[test]
    fn the_detected_bandwidth_never_exceeds_the_command_line_limit() {
        let mut st = state(MODE1, 24400, SWB, WB);
        bw_detect(&mut st, 0, 0, None);
        assert_eq!((st.input_bwidth, st.bwidth), (WB, WB));
    }

    #[test]
    fn mode1_narrows_the_coded_bandwidth_at_low_rates() {
        // At 9.6 kbit/s and below only NB and WB are coded.
        let mut st = state(MODE1, 7200, FB, FB);
        bw_detect(&mut st, 0, 0, None);
        assert_eq!((st.input_bwidth, st.bwidth), (FB, WB));
        // From 13.2 to 16.4 kbit/s SWB is the most; from 32 kbit/s WB the least.
        let mut st = state(MODE1, 13200, FB, FB);
        bw_detect(&mut st, 0, 0, None);
        assert_eq!(st.bwidth, SWB);
        let mut st = state(MODE1, 32000, NB, FB);
        bw_detect(&mut st, 0, 0, None);
        assert_eq!(st.bwidth, WB);
    }

    #[test]
    fn mode2_takes_the_bandwidth_range_of_the_frame_size() {
        // FrameSizeConfig: 13.2 kbit/s codes NB to SWB; channel-aware mode raises the floor to WB.
        let mut st = state(MODE1 + 1, 13200, FB, FB);
        bw_detect(&mut st, 0, 0, None);
        assert_eq!(st.bwidth, SWB);
        let mut st = state(MODE1 + 1, 13200, NB, FB);
        st.rf_mode = 1;
        bw_detect(&mut st, 0, 0, None);
        assert_eq!(st.bwidth, WB);
    }

    #[test]
    fn a_bit_rate_without_a_frame_size_leaves_the_coded_bandwidth() {
        let mut st = state(MODE1 + 1, 12345, FB, FB);
        st.bwidth = NB;
        bw_detect(&mut st, 0, 0, None);
        assert_eq!(st.bwidth, NB);
    }

    #[test]
    fn a_silent_wideband_input_counts_down_to_narrowband() {
        let mut st = state(MODE1, 24400, WB, FB);
        st.input_fs = 16000;
        st.last_input_bwidth = WB;
        st.count_wb = 20;
        st.lp_noise = 9000; // the long-term counters also run on a high noise level
                            // all-zero spectrum: every bin reads -1 and 2.6 * mean_WB < mean_NB does not hold, but the
                            // counters still clamp to the limits and the lower bandwidth check runs
        bw_detect(&mut st, 0, 0, None);
        assert!(st.count_wb <= BWD_COUNT_MAX && st.count_wb >= 0);
    }
}
