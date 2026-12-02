//! TS 26.442 `lib_enc/cod_tcx.c`: the TCX encoder core: the windowing and transform of the
//! frame, the spectrum shaping with the LPC envelope, the quantization and the internal TCX
//! decoder (`quantize_spectrum`, in `quantize`), and the memory update after the frame.
//!
//! `coder_tcx` is split at the reference's `ProcessIGF` call: [`coder_tcx_front`] runs up to it,
//! [`coder_tcx_back`] from it; [`coder_tcx`] runs `ProcessIGF` between the two.
//!
//! `Overflow` and `Carry`: `HBAutocorrelation` clears and reads `Overflow` (its running sum is
//! the one place); the noise filling seed in `QuantizeSpectrum` consumes the `Carry` the encoder
//! left behind, which the state keeps in `st.stl`.

mod quantize;

pub use quantize::quantize_spectrum;

use crate::evs::basop::{mpy_32_16_1, mpy_32_16_r};
use crate::evs::cnst::{
    ACELP_13K20, ACELP_9K60, ACELP_CORE, FDNS_NPTS, LTPSIZE, L_FRAME_MAX, L_FRAME_PLUS,
    L_MDCT_OVLP_MAX, M, NOISE_FILL_RANGES, N_MAX, SWB, TCX_20, TCX_5, TRANSITION_OVERLAP,
};
use crate::evs::com::ari_hm::ContextHmConfig;
use crate::evs::com::basop_util::{divide3232, imult3216, isqrt16};
use crate::evs::com::codec_tcx_common::tcx_get_noise_filling_tilt;
use crate::evs::com::edct::edct;
use crate::evs::com::tcx_mdct::tcx_mdct;
use crate::evs::com::tcx_utils::set_tns_config;
use crate::evs::com::tcx_utils::{
    get_inv_frame_len, lpc2mdct, mdct_shaping, window_signal, Lpc2MdctOutputs,
};
use crate::evs::com::tns_base::{apply_tns_filter, STnsData};
use crate::evs::com::weight_a::weight_a;
use crate::evs::com::wtda::wtda;
use crate::evs::dec::state::TcxConfig;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::tcx_utils_enc::{
    analyze_power_spectrum, attenuate_nb_spectrum, process_igf, psych_adapt_low_freq_emph,
    tcx_encoder_memory_update,
};
use crate::evs::enc::tns_base_enc::{detect_tns_filt, encode_tns_data};
use crate::evs::enc::waveadjust_fec_cod::sfm_cal;
use crate::itu::basic_ops::{
    add, l_abs, l_add, l_deposit_l, l_shl, l_shr, l_sub, mult_r, norm_l, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_msu0, l_mult0, lshr};
use crate::CodecError;

/// `HBAutocorrelation`: the autocorrelation `r[0..=m]` of the windowed frame `speech` (`speech_at`
/// the reference's pointer), `r[0]` normalised and the others scaled alike, with the signal
/// scaled down first where its energy would overflow. `Overflow` is tracked as the reference's
/// global: set by a saturating addition, cleared where the reference clears it.
pub fn hb_autocorrelation(
    tcx_cfg: &TcxConfig,
    left_overlap_mode: i16,
    right_overlap_mode: i16,
    speech: &[i16],
    speech_at: usize,
    l_frame: i16,
    r: &mut [i32],
    m: i16,
) {
    let mut y = [0i16; (L_MDCT_OVLP_MAX + L_FRAME_PLUS + L_MDCT_OVLP_MAX) as usize];
    let (mut left_overlap, mut right_overlap) = (0i16, 0i16);
    let mut l_frame = l_frame;

    // Windowing
    window_signal(
        tcx_cfg,
        tcx_cfg.tcx_offset,
        left_overlap_mode,
        right_overlap_mode,
        &mut left_overlap,
        &mut right_overlap,
        speech,
        speech_at,
        &mut l_frame,
        &mut y,
        0,
    );

    // Autocorrelation
    let len = add(l_frame, shr(add(left_overlap, right_overlap), 1)) as usize;

    // calculate shift
    let mut shift: i16 = 0;
    let mut l_sum = l_deposit_l(0);
    let mut overflow = false;
    let saturates_add = |a: i32, b: i32| i64::from(a) + i64::from(b) > i64::from(i32::MAX);
    let mut i = 0usize;
    while i < len {
        // Test Addition: the reference's `L_mac0` sets Overflow when the sum saturates
        let square = l_mult0(y[i], y[i]);
        if saturates_add(l_sum, square) {
            overflow = true;
        }
        if overflow {
            overflow = false;
            shift = 1;
            let mut l_tmp = l_msu0(0, y[i], y[i]);
            l_tmp = l_shr(l_tmp, 1);
            l_sum = l_add(l_shr(l_sub(l_sum, 1), 1), 1);

            overflow |= saturates_add(l_sum, -l_tmp);
            l_sum = l_sub(l_sum, l_tmp);

            for &yj in &y[i + 1..len] {
                let mut l_tmp = l_msu0(0, yj, yj);
                l_tmp = l_shr(l_tmp, shift);

                // Test Addition
                overflow |= saturates_add(l_sum, l_tmp.wrapping_neg());
                if overflow {
                    overflow = false;
                    shift = add(shift, 1);
                    l_tmp = l_shr(l_tmp, 1);
                    l_sum = l_add(l_shr(l_sub(l_sum, 1), 1), 1);
                }
                overflow |= saturates_add(l_sum, l_tmp.wrapping_neg());
                l_sum = l_sub(l_sum, l_tmp);
            }
            break;
        }
        // Perform Addition
        l_sum = l_mac0(l_sum, y[i], y[i]);
        i += 1;
    }

    // scale signal to avoid overflow in autocorrelation
    if shift > 0 {
        let fact = lshr(-32768, shift);
        for value in &mut y[..len] {
            *value = mult_r(*value, fact);
        }
    }

    // Compute and normalize r[0]
    l_sum = l_mac0(1, y[0], y[0]);
    for &value in &y[1..len] {
        l_sum = l_mac0(l_sum, value, value);
    }

    let norm = norm_l(l_sum);
    l_sum = l_shl(l_sum, norm);
    r[0] = l_sum;

    // Compute r[1] to r[m]
    for i in 1..=m as usize {
        l_sum = l_mult0(y[0], y[i]);
        for j in 1..len - i {
            l_sum = l_mac0(l_sum, y[j], y[j + i]);
        }

        l_sum = l_shl(l_sum, norm);
        r[i] = l_sum;
    }
}

/// The peak reduction of `ShapeSpectrum` in the IGF region (9.6 and 13.2 kbit/s SWB): when the
/// highest line there stands out against the low band's peak, the high band is scaled down by
/// a factor of up to 3 (1.5 with the new arithmetic coder), "to make life of the core-coder
/// easier".
fn reduce_igf_peaks(
    st: &EncoderState,
    spectrum: &mut [i32],
    l_frame: i16,
    l_spec: i16,
    max_low_pre: i32,
    max_high_pre: i32,
) {
    let max_fac_m: i16 = 24576;
    // max_fac = 3
    let mut max_fac_s: i16 = 2;
    if st.tcx_lpc_shaped_ari != 0 {
        // max_fac = 1.5
        max_fac_s = 1;
    }

    let sf_width = shr(l_frame, 1);

    let mut max_low2: i32 = 0;
    let mut dist_low: i16 = 0;
    for i in 0..sf_width {
        let tmp = l_abs(spectrum[(l_frame - 1 - i) as usize]);
        if l_sub(tmp, max_low2) > 0 {
            max_low2 = l_add(0, tmp);
            dist_low = i;
        }
    }

    let mut max_low1: i32 = 0;
    for i in 0..sub(l_frame, sf_width) {
        let tmp = l_abs(spectrum[(l_frame - sf_width - 1 - i) as usize]);
        if l_sub(tmp, max_low1) > 0 {
            max_low1 = l_add(0, tmp);
        }
        if tmp > max_low2 {
            dist_low = add(sf_width, i);
        }
    }

    let mut max_low = max_low1.max(max_low2);

    let mut max_high: i32 = 0;
    let mut dist_high: i16 = 0;
    for i in 0..sub(l_spec, l_frame) {
        let tmp = l_abs(spectrum[(l_frame + i) as usize]);
        if l_sub(tmp, max_high) > 0 {
            max_high = l_add(0, tmp);
            dist_high = i;
        }
    }

    // at least 9 bits headroom are needed for below multiplicitions
    let mut shift: i16 = 0;
    let mut headroom: i16 = 31;

    let tmp16 = norm_l(max_low);
    if max_low != 0 {
        headroom = headroom.min(tmp16);
    }

    let tmp16 = norm_l(max_low2);
    if max_low2 != 0 {
        headroom = headroom.min(tmp16);
    }

    let tmp16 = norm_l(max_high);
    if max_high != 0 {
        headroom = headroom.min(tmp16);
    }

    if sub(headroom, 9) < 0 {
        shift = sub(9, headroom);
    }
    max_low = l_shr(max_low, shift);
    max_low2 = l_shr(max_low2, shift);
    max_high = l_shr(max_high, shift);

    if l_sub(
        imult3216(max_high, dist_high),
        imult3216(l_shr(max_low, 2), dist_low),
    ) > 0
        && l_sub(max_low_pre, l_shr(max_high_pre, 4)) > 0
        && l_sub(max_high, l_shl(mpy_32_16_r(max_low2, max_fac_m), max_fac_s)) > 0
    {
        let mut fac = divide3232(max_low2, max_high);
        fac = shl(mult_r(fac, max_fac_m), max_fac_s);

        for i in 0..sub(l_spec, l_frame) {
            let at = (l_frame + i) as usize;
            spectrum[at] = mpy_32_16_1(spectrum[at], fac);
        }
    }
}

/// `TNSAnalysis`: detect the TNS filters of a frame (`tcx_mode`: `TCX_20`, `TCX_10`, or `TCX_5`
/// for two TCX5 windows interleaved in one spectrum) and, when one is on, replace `spectrum` by
/// the residual of the analysis filter. The current TNS configuration of `tcx_cfg` is selected
/// from the frame kind and whether the last frame was ACELP (`is_after_acelp`); `use_tns` and
/// `tns_data` receive the decision and the filters, `prediction_gain` (`NULL` as `None`) the
/// first filter's prediction gain.
///
/// The reference's `L_spec` argument is overwritten by the upper border of the selected
/// configuration before it is read, so it is not used.
///
/// For TCX5 the low-frequency lines of the two windows are first rearranged (the first eight
/// lines of both follow each other) for the analysis and put back after it.
pub fn tns_analysis(
    tcx_cfg: &mut TcxConfig,
    l_frame: i16,
    _l_spec: i16,
    tcx_mode: i16,
    is_after_acelp: i8,
    spectrum: &mut [i32],
    tns_data: &mut STnsData,
    use_tns: &mut i8,
    prediction_gain: Option<&mut i16>,
) {
    let mut buff = [0i32; 8];
    let mut tmp: i16 = 0;
    let mut tmp2: i16 = 0;

    // Init TNS
    *use_tns = 0;

    if tcx_cfg.f_is_tns_allowed != 0 {
        let current = (
            usize::from(sub(tcx_mode, TCX_20) == 0),
            usize::from(is_after_acelp != 0),
        );
        tcx_cfg.p_current_tns_config = Some(current);
        let tns_config = &tcx_cfg.tns_config[current.0][current.1];
        let l_spec = tns_config.i_filter_borders[0];

        // Temporal Noise Shaping analysis
        if sub(tcx_mode, TCX_5) == 0 {
            tmp = shr(l_frame, 2);

            // rearrange LF sub-window lines prior to TNS analysis & filtering
            tmp2 = shr(l_spec, 1);
            let (t, t2) = (tmp as usize, tmp2 as usize);
            if sub(tmp2, tmp) < 0 {
                spectrum.copy_within(8..t2, 16);
                spectrum.copy_within(t..t + 8, 8);
                spectrum.copy_within(t + 8..t + 8 + (t2 - 8), t2 + 8);
            } else {
                buff.copy_from_slice(&spectrum[t..t + 8]);
                spectrum.copy_within(8..t, 16);
                spectrum[8..16].copy_from_slice(&buff);
            }
        }

        *use_tns = detect_tns_filt(tns_config, spectrum, tns_data, prediction_gain) as i8;

        // If TNS should be used then get the residual after applying it inplace in spectrum
        if *use_tns != 0 {
            apply_tns_filter(tns_config, tns_data, spectrum, 1);
        }

        if sub(tcx_mode, TCX_5) == 0 {
            // undo rearrangement of LF sub-window lines prior to TNS analysis
            let (t, t2) = (tmp as usize, tmp2 as usize);
            if sub(tmp2, tmp) < 0 {
                spectrum.copy_within(t2 + 8..t2 + 8 + (t2 - 8), t + 8);
                spectrum.copy_within(8..16, t);
                spectrum.copy_within(16..16 + (t2 - 8), 8);
                spectrum[t2..t2 + (t - t2)].fill(0);
                spectrum[t + t2..t + t2 + (t - t2)].fill(0);
            } else {
                buff.copy_from_slice(&spectrum[8..16]);
                spectrum.copy_within(16..16 + (t - 8), 8);
                spectrum[t..t + 8].copy_from_slice(&buff);
            }
        }
    }
}

/// `ShapeSpectrum`: pre-shape `spectrum` in the frequency domain with the weighted LPC envelope
/// `a` (`Wz`): the MDCT gains of the envelope go to `gainlpc` (inverse, for the decoder side)
/// and are applied to the lines; the noise filling tilt is updated and, for SWB at 9.6 and
/// 13.2 kbit/s, the peaks in the IGF region are reduced. `pf_use_tns` is the TNS flag of the
/// frame.
pub fn shape_spectrum(
    st: &mut EncoderState,
    a: &[i16],
    gainlpc: &mut [i16],
    gainlpc_e: &mut [i16],
    l_frame_glob: i16,
    l_spec: i16,
    spectrum: &mut [i32],
    pf_use_tns: i8,
) {
    let mut ap = [0i16; M as usize + 2];
    let mut gainlpc_noinv = [0i16; FDNS_NPTS as usize];
    let mut gainlpc_noinv_e = [0i16; FDNS_NPTS as usize];
    let mut max_low_pre: i32 = 0;
    let mut max_high_pre: i32 = 0;

    // Init lengths
    let mut l_frame = l_frame_glob;
    let mut l_spec = l_spec;
    let mut gamma1 = st.gamma;
    if st.enable_tcx_lpc != 0 {
        gamma1 = 0x7FFF;
    }

    // if past frame is ACELP
    if st.last_core == 0 {
        l_frame = add(l_frame, st.tcx_cfg.tcx_offset);
        l_spec = add(l_spec, shr(st.tcx_cfg.tcx_coded_lines, 2));
        if st.tcx_cfg.lfac_next < 0 {
            l_frame = sub(l_frame, st.tcx_cfg.lfac_next);
        }
    }

    let _ = tcx_get_noise_filling_tilt(
        a,
        M,
        l_frame,
        i16::from(st.total_brate >= i32::from(ACELP_13K20) && st.rf_mode == 0),
        &mut st.noise_tilt_factor,
        &mut st.stl,
    );

    // Calculate Spectrum Flatness Measure for the TCX Concealment
    if st.enable_plc_waveadjust != 0 {
        st.tcx_cfg.sfm2 = sfm_cal(spectrum, 200.min(l_frame));
    }

    let igf_swb = (st.total_brate == i32::from(ACELP_9K60) && st.bwidth == SWB)
        || (st.total_brate == i32::from(ACELP_13K20) && st.bwidth == SWB);
    if igf_swb {
        max_low_pre = 0;
        for &value in &spectrum[..l_frame as usize] {
            let tmp = l_abs(value);
            if l_sub(tmp, max_low_pre) > 0 {
                max_low_pre = l_add(0, tmp);
            }
        }

        max_high_pre = 0;
        for i in 0..(l_spec - l_frame).max(0) as usize {
            let tmp = l_abs(spectrum[l_frame as usize + i]);
            if l_sub(tmp, max_high_pre) > 0 {
                max_high_pre = l_add(0, tmp);
            }
        }
    }

    // Pre-shaping in frequency domain using weighted LPC (Wz)
    weight_a(a, &mut ap, gamma1, M);

    lpc2mdct(
        &ap,
        M,
        &mut Lpc2MdctOutputs {
            mdct_gains: Some(&mut gainlpc_noinv),
            mdct_gains_exp: Some(&mut gainlpc_noinv_e),
            mdct_inv_gains: Some(gainlpc),
            mdct_inv_gains_exp: Some(gainlpc_e),
        },
    );
    let (gainlpc, gainlpc_e) = (&*gainlpc, &*gainlpc_e);

    mdct_shaping(spectrum, l_frame, &gainlpc_noinv, &gainlpc_noinv_e);
    for i in l_frame..l_spec {
        let at = i as usize;
        spectrum[at] = l_shl(
            mpy_32_16_1(spectrum[at], gainlpc_noinv[FDNS_NPTS as usize - 1]),
            gainlpc_noinv_e[FDNS_NPTS as usize - 1],
        );
    }

    // reduce the peaks in the IGF region, to make life of the core-coder easier...
    if igf_swb {
        reduce_igf_peaks(st, spectrum, l_frame, l_spec, max_low_pre, max_high_pre);
    }

    if st.tcxonly != 0 && st.tcxltp != 0 && st.tcxltp_gain > 0 && pf_use_tns == 0 {
        psych_adapt_low_freq_emph(spectrum, gainlpc, gainlpc_e);
    }
}

/// `coder_tcx`, first half: window the frame, transform it (MDCT, or the ALDO windows' DCT) into
/// `spectrum` (exponent `spectrum_e`), attenuate the upper end of a narrow-band spectrum and
/// analyse the power spectrum (`power_spec`, `power_spec_e`) and the noise measure, then the TNS
/// analysis (`l_frame_glob` the core frame length, `l_spec` the coded lines): with TNS allowed
/// the filters go to `st.tns_data[0]` (`st.f_use_tns[0]`) and the spectrum becomes the residual.
pub fn coder_tcx_front(
    st: &mut EncoderState,
    l_frame_glob: i16,
    l_frame_tcx_glob: i16,
    l_spec: i16,
    spectrum: &mut [i32],
    spectrum_e: &mut i16,
    power_spec: &mut [i32],
    power_spec_e: &mut i16,
) {
    let mut win = [0i16; (N_MAX + L_MDCT_OVLP_MAX) as usize];
    let mut win_mdst = [0i16; (N_MAX + L_MDCT_OVLP_MAX) as usize];
    let (mut left_overlap, mut right_overlap) = (-1i16, -1i16);

    let mut l_frame = l_frame_tcx_glob;
    let using_win = sub(st.tcx_cfg.tcx_last_overlap_mode, TRANSITION_OVERLAP) == 0;

    // Windowing
    if using_win {
        window_signal(
            &st.tcx_cfg,
            st.tcx_cfg.tcx_offset_fb,
            st.tcx_cfg.tcx_last_overlap_mode,
            st.tcx_cfg.tcx_curr_overlap_mode,
            &mut left_overlap,
            &mut right_overlap,
            &st.input_buff,
            st.speech_tcx,
            &mut l_frame,
            &mut win,
            1,
        );

        // Compute MDCT
        *spectrum_e = 16;
        tcx_mdct(
            &win,
            spectrum,
            spectrum_e,
            left_overlap,
            sub(l_frame, shr(add(left_overlap, right_overlap), 1)),
            right_overlap,
        );
    } else {
        let mut tmp_buf = [0i32; L_FRAME_PLUS as usize];
        let mut q: i16 = 0;
        let mut q_old_wtda: i16 = 0;

        wtda(
            &mut st.input_buff,
            st.new_speech_tcx,
            &mut q,
            &mut tmp_buf,
            None,
            &mut q_old_wtda,
            st.tcx_cfg.tcx_last_overlap_mode,
            st.tcx_cfg.tcx_curr_overlap_mode,
            l_frame,
        );

        let mut left_overlap_mode = st.tcx_cfg.tcx_last_overlap_mode;
        if sub(left_overlap_mode, crate::evs::cnst::ALDO_WINDOW) == 0 {
            left_overlap_mode = crate::evs::cnst::FULL_OVERLAP;
        }
        let mut right_overlap_mode = st.tcx_cfg.tcx_curr_overlap_mode;
        if sub(right_overlap_mode, crate::evs::cnst::ALDO_WINDOW) == 0 {
            right_overlap_mode = crate::evs::cnst::FULL_OVERLAP;
        }

        window_signal(
            &st.tcx_cfg,
            st.tcx_cfg.tcx_offset_fb,
            left_overlap_mode,
            right_overlap_mode,
            &mut left_overlap,
            &mut right_overlap,
            &st.input_buff,
            st.speech_tcx,
            &mut l_frame,
            &mut win_mdst,
            1,
        );

        // scale by NORM_MDCT_FACTOR / L
        let tmp1 = mult_r(
            shl(l_frame, 4),
            26214, /* 128.f / NORM_MDCT_FACTOR Q15 */
        ); // 4Q11
        let mut tmp2: i16 = 4;
        let tmp1 = isqrt16(tmp1, &mut tmp2);

        for value in &mut tmp_buf[..l_frame as usize] {
            *value = mpy_32_16_1(*value, tmp1);
        }
        q = sub(q, tmp2);

        // DCT
        edct(&tmp_buf, spectrum, l_frame, &mut q);
        *spectrum_e = sub(31, q);
    }

    // Attenuate upper end of NB spectrum, to simulate ACELP behavior
    if st.narrow_band != 0 {
        attenuate_nb_spectrum(l_frame, spectrum);
    }

    // Compute noise-measure flags for spectrum filling and quantization (0: tonal, 1:
    // noise-like). Detect low pass if present.
    let p_win_mdst: &[i16] = if using_win { &win } else { &win_mdst };

    let core_frame_length = round_word(l_shl(
        mpy_32_16_1(
            l_mult0(l_frame, st.l_frame),
            get_inv_frame_len(st.l_frame_tcx),
        ),
        16 - 6,
    ));
    analyze_power_spectrum(
        st,
        core_frame_length,
        l_frame,
        left_overlap,
        right_overlap,
        spectrum,
        *spectrum_e,
        p_win_mdst,
        power_spec,
        power_spec_e,
    );

    if st.tcx_cfg.f_is_tns_allowed != 0 {
        set_tns_config(
            &mut st.tcx_cfg,
            i8::from(sub(l_frame_glob, st.l_frame) == 0),
            i8::from(st.last_core == 0),
        );
        tns_analysis(
            &mut st.tcx_cfg,
            l_frame,
            l_spec,
            TCX_20,
            i8::from(st.last_core == 0),
            spectrum,
            &mut st.tns_data[0],
            &mut st.f_use_tns[0],
            Some(&mut st.h_igf_enc.tns_prediction_gain),
        );
    } else {
        st.f_use_tns[0] = 0;
        st.f_use_tns[1] = 0;
    }
}

/// `coder_tcx`, second half (after the reference's `ProcessIGF`): shape the spectrum with the
/// LPC envelope `a`, encode the TNS data into `prm`, quantize the spectrum within `nb_bits` (less
/// the IGF and TNS bits) and run the internal decoder. `aqind` is the frame-independent
/// quantized LPC (`None` is the reference's NULL, which the LPC-shaped arithmetic coder, the only
/// reader of it, refuses), `n` the frame counter in the super-frame, `prm` the TCX parameters.
pub fn coder_tcx_back(
    st: &mut EncoderState,
    n: i16,
    a: &[i16],
    aqind: Option<&[i16]>,
    l_frame_glob: i16,
    l_frame_tcx_glob: i16,
    l_spec: i16,
    nb_bits: i16,
    tcxonly: i8,
    spectrum: &mut [i32],
    spectrum_e: &mut i16,
    prm: &mut [i16],
    hm_cfg: &mut ContextHmConfig<'_>,
) -> Result<(), CodecError> {
    let mut gainlpc = [0i16; FDNS_NPTS as usize];
    let mut gainlpc_e = [0i16; FDNS_NPTS as usize];
    let mut tns_size: i16 = 0; // number of tns parameters put into prm
    let mut tns_bits: i16 = 0; // number of tns bits in the frame
    let ltp_bits: i16 = 0;
    let mut nb_bits = nb_bits;

    shape_spectrum(
        st,
        a,
        &mut gainlpc,
        &mut gainlpc_e,
        l_frame_glob,
        l_spec,
        spectrum,
        st.f_use_tns[0],
    );
    if st.igf != 0 {
        nb_bits = sub(nb_bits, st.h_igf_enc.info_total_bits_per_frame_written);
    }

    if st.tcx_cfg.f_is_tns_allowed != 0 {
        encode_frame_tns_data(
            st,
            0,
            prm,
            1 + NOISE_FILL_RANGES + LTPSIZE,
            &mut tns_size,
            &mut tns_bits,
        );
    }

    let synth_at = st.synth;
    let f_use_tns = st.f_use_tns[0];
    quantize_spectrum(
        st,
        a,
        aqind,
        &gainlpc,
        &gainlpc_e,
        synth_at,
        l_frame_glob,
        l_frame_tcx_glob,
        l_spec,
        sub(sub(nb_bits, tns_bits), ltp_bits),
        tcxonly,
        spectrum,
        spectrum_e,
        0,
        f_use_tns,
        tns_size,
        prm,
        n,
        hm_cfg,
    )?;

    st.lp_dmem.nbits = add(st.lp_dmem.nbits, add(tns_bits, ltp_bits));
    Ok(())
}

/// `EncodeTnsData(st->tcx_cfg.pCurrentTnsConfig, &st->tnsData[frame], prm + at, ...)`: map the
/// TNS filters of `st.tns_data[frame]` onto the values of the bit stream at `prm[at..]` (`size`
/// values, `bits` bits). Without a current TNS configuration (the reference would dereference
/// NULL; the analysis always selects one first) nothing is written.
pub(crate) fn encode_frame_tns_data(
    st: &EncoderState,
    frame: usize,
    prm: &mut [i16],
    at: i16,
    size: &mut i16,
    bits: &mut i16,
) {
    if let Some((i, j)) = st.tcx_cfg.p_current_tns_config {
        encode_tns_data(
            &st.tcx_cfg.tns_config[i][j],
            &st.tns_data[frame],
            &mut prm[at.max(0) as usize..],
            size,
            bits,
        );
    }
}

/// `coder_tcx`: the TCX coder of a frame: [`coder_tcx_front`], `ProcessIGF` (IGF frames) and
/// [`coder_tcx_back`].
///
/// The reference's `Aqind` (the frame-independent quantized LPC) only feeds the LPC-shaped
/// arithmetic coder (`tcx_lpc_shaped_ari`, 9.6 kbit/s and channel-aware frames). This entry does
/// not take it: a frame that needs it returns [`CodecError::Unsupported`] before the state is
/// touched, and [`coder_tcx_back`] (which takes it) is the entry for those frames until the
/// caller passes `Aqind` here.
pub fn coder_tcx(
    st: &mut EncoderState,
    n: i16,
    a: &[i16],
    l_frame_glob: i16,
    l_frame_tcx_glob: i16,
    l_spec: i16,
    nb_bits: i16,
    tcxonly: i8,
    spectrum: &mut [i32],
    spectrum_e: &mut i16,
    prm: &mut [i16],
    hm_cfg: &mut ContextHmConfig<'_>,
) -> Result<(), CodecError> {
    if st.tcx_lpc_shaped_ari != 0 {
        return Err(CodecError::Unsupported(
            "coder_tcx: the Aqind argument of the LPC-shaped arithmetic coder (call site)",
        ));
    }
    let mut power_spec = [0i32; N_MAX as usize];
    let mut power_spec_e: i16 = 0;

    coder_tcx_front(
        st,
        l_frame_glob,
        l_frame_tcx_glob,
        l_spec,
        spectrum,
        spectrum_e,
        &mut power_spec,
        &mut power_spec_e,
    );
    if st.igf != 0 {
        let is_tns_active = i16::from(st.f_use_tns[0]);
        let is_transition = i16::from(st.last_core == ACELP_CORE);
        process_igf(
            st,
            spectrum,
            *spectrum_e,
            &mut power_spec,
            power_spec_e,
            1,
            is_tns_active,
            is_transition,
            0,
        );
    }
    coder_tcx_back(
        st,
        n,
        a,
        None,
        l_frame_glob,
        l_frame_tcx_glob,
        l_spec,
        nb_bits,
        tcxonly,
        spectrum,
        spectrum_e,
        prm,
        hm_cfg,
    )
}

/// `coder_tcx_post`: after the TCX frame, update the LPD memories of `st.lp_dmem` from the
/// synthesis in `st.synth` (the reference's `synth`) and the target weighted signal
/// `st.wspeech_enc`; `a` and `ai` are the quantized and the unquantized LPC filters.
pub fn coder_tcx_post(st: &mut EncoderState, a: &[i16], ai: &[i16], q_new: i16, shift: i16) {
    let mut xn_buf = [0i16; L_FRAME_MAX as usize];
    let l_frame = st.l_frame as usize;

    // TCX output
    xn_buf[..l_frame].copy_from_slice(&st.buf_synth[st.synth..st.synth + l_frame]);

    // Memory update
    // Update LPDmem (Txnq,syn,syn_pe,old_exc,wsyn,Ai,Aq)
    // (only the rates below TCX-only read the target weighted signal, whose buffer is not even
    // as long as the frame at the TCX-only rates of the widest bandwidths)
    let wsig_last = if st.tcxonly == 0 {
        st.buf_wspeech_enc[st.wspeech_enc + l_frame - 1]
    } else {
        0
    };
    let (l_frame_fx, preemph) = (st.l_frame, st.tcx_cfg.preemph_fac);
    tcx_encoder_memory_update(
        wsig_last, &xn_buf, l_frame_fx, ai, a, preemph, st, q_new, shift,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_without_tns_leaves_the_tns_flags_off() {
        let mut st = Box::new(EncoderState::zeroed());
        st.f_use_tns = [1, 1];
        st.tcx_cfg.f_is_tns_allowed = 0;
        let mut spectrum = vec![0i32; N_MAX as usize];
        let (mut spectrum_e, mut power_e) = (0, 0);
        let mut power = vec![0i32; N_MAX as usize];
        coder_tcx_front(
            &mut st,
            256,
            256,
            256,
            &mut spectrum,
            &mut spectrum_e,
            &mut power,
            &mut power_e,
        );
        assert_eq!(st.f_use_tns, [0, 0]);
    }
}
