//! Frequency-domain comfort noise generation, the parts shared by encoder and decoder: partitions,
//! log-range compression, minimum-statistics noise estimation, STFT analysis / synthesis
//! (TS 26.442 `lib_com/fd_cng_com.c`; TS 26.445 §5.6.3, §6.7.3).
//!
//! `olapBufferAna` / `olapBufferSynth2` are offsets into the owning `FdCngDec`'s buffers, so the
//! functions that use them take those buffers as parameters.

use crate::evs::basop::{mpy_32_16_1, mpy_32_32, mult_32_16};
use crate::evs::cnst::{
    CNG_ISF_FACT_FX, CNG_NORM_RECIPROCAL_RANGE_SHIFT, CNG_RAND_GAUSS_SHIFT, INT_FS_16K_FX,
    LD_DATA_SCALE, L_FRAME, L_FRAME16K, L_SUBFR, NB, NOISE_HEADROOM, WB,
};
use crate::evs::com::basop_util::{
    basop_util_add_mant32_exp, basop_util_divide3232_scale, basop_util_divide_mant_exp,
    basop_util_inv_log2, basop_util_log2, basop_util_norm_s_bands2shift, basop_util_pow2,
    dot_product_sq16_hq, get_norm_reciprocal_word16, get_scale_factor32, isqrt32, sqrt32,
};
use crate::evs::com::deemph::e_util_deemph2;
use crate::evs::com::fft::basop_rfft;
use crate::evs::com::lpc_tools::e_lpc_lev_dur;
use crate::evs::com::lsf_tools::{e_lpc_a_lsp_conversion, e_lpc_lsp_lsf_conversion, lsp2lsf};
use crate::evs::com::preemph::{e_util_f_preemph2, e_util_f_preemph3};
use crate::evs::com::residu::residu3;
use crate::evs::com::rom_basop_util::basop_get_tables;
use crate::evs::com::swb_tbe_com::{interp_code_4over2, interp_code_5over2};
use crate::evs::com::syn_filt::e_util_synthesis_in_place;
use crate::evs::dec::state::FdCngCom;
use crate::evs::rom::types::PWord16;
use crate::evs::rom::{D_ARRAY, ENR_ATT_FX, M_ARRAY, SCALETABLE};
use crate::itu::basic_ops::{
    add, div_s, extract_h, extract_l, l_abs, l_add, l_deposit_h, l_deposit_l, l_mult, l_negate,
    l_shl, l_shr, l_shr_r, l_sub, mult, mult_r, norm_l, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::l_extract;
use crate::itu::stl2009::{i_mult, l_mac0, l_msu0, l_mult0, mac_r, StlFlags};

/// `MAX_32`.
const MAX_32: i32 = 0x7FFF_FFFF;
/// `WORD32_BITS`, `WORD16_BITS`.
const WORD32_BITS: i16 = 32;
const WORD16_BITS: i16 = 16;
/// `MSNUMSUBFR`, `MSSUBFRLEN`, `MSBUFLEN`.
const MSNUMSUBFR: i16 = 6;
const MSSUBFRLEN: i16 = 12;
const MSBUFLEN: i16 = 5;
/// `NPART_SHAPING`: the most partitions any caller has.
const NPART_SHAPING: usize = 62;
/// `M`, the LP order of the CNG excitation filter.
const M: usize = 16;
/// `FFTLEN2`.
const FFTLEN2: usize = 320;

mod minimum_statistics;
pub use minimum_statistics::minimum_statistics;

/// `createFdCngCom`: allocates the (zeroed) common FD-CNG state. Init time only.
pub fn create_fd_cng_com(h_fd_cng_com: &mut Option<Box<FdCngCom>>) {
    *h_fd_cng_com = Some(Box::new(FdCngCom::zeroed()));
}

/// `deleteFdCngCom`: releases the common FD-CNG state.
pub fn delete_fd_cng_com(h_fd_cng_com: &mut Option<Box<FdCngCom>>) {
    *h_fd_cng_com = None;
}

/// `initFdCngCom`: initialises the common FD-CNG state; `scale` is the core's scaling
/// (`mult(scale, scale)` must exceed 2048, which the reference asserts).
pub fn init_fd_cng_com(hs: &mut FdCngCom, scale: i16) {
    // Calculate CLDFB scaling factor
    hs.inv_scaling_factor = shl(mult(scale, scale), 1);
    hs.scaling_factor = div_s(0x4000, hs.inv_scaling_factor);

    // Initialize the overlap-add
    hs.time_domain_buffer.fill(0);
    hs.olap_buffer_ana = None;
    hs.olap_buffer_synth.fill(0);
    hs.olap_buffer_synth2 = None;

    // Initialize the comfort noise generation
    hs.fft_buffer.fill(0);
    hs.cng_noise_level.fill(0);

    // Initialize quantizer
    hs.sid_noise_est.fill(0);
    hs.a_cng.fill(0);
    hs.a_cng[0] = 4096; // 1.0 in Q12

    // Set some counters and flags
    hs.inactive_frame_counter = 0;
    hs.active_frame_counter = 0;
    hs.frame_type_previous = 0xFF; // ACTIVE_FRAME
    hs.flag_noisy_speech = 0;
    hs.likelihood_noisy_speech = 0;

    // Initialize noise estimation algorithm
    hs.num_core_bands = 0;
    hs.stop_band = 0;
    hs.start_band = 0;
    hs.stop_ff_tbin = 0;
    hs.frame_size = 0;
    hs.fftlen = 0;
    hs.periodog.fill(0);
    mhvals(MSNUMSUBFR * MSSUBFRLEN, &mut hs.ms_m_win);
    mhvals(MSSUBFRLEN, &mut hs.ms_m_subwin);
    hs.ms_periodog_sum = [0; 2];
    hs.ms_periodog_sum_exp = [0; 2];
    hs.ms_psd_sum = [0; 2];
    hs.ms_slope = [0; 2];
    hs.ms_qeq_inv_av = [0; 2];
    hs.ms_qeq_inv_av_exp = [0; 2];
    hs.ms_fr_cnt_init_counter = 0;
    hs.ms_fr_cnt_init_thresh = 1;
    hs.init_old = 0;
    hs.offsetflag = 0;
    hs.ms_fr_cnt = MSSUBFRLEN;
    hs.ms_min_buffer_ptr = 0;
    hs.ms_alpha_cor = [644_245_120; 2]; // 0.3 in Q31
    hs.exp_cldfb_periodog = 0;
}

/// `initPartitions`: the partition upper bounds `part_out` (relative to `start_band`) from the
/// table `part_in` (or one band per partition when `None`), every band below `stop_band_fr`
/// becoming its own partition; then their midbands and sizes ([`getmidbands`]).
pub fn init_partitions(
    part_in: Option<&[i16]>,
    npart_in: i16,
    start_band: i16,
    stop_band: i16,
    part_out: &mut [i16],
    npart_out: &mut i16,
    midband: &mut [i16],
    psize: &mut [i16],
    psize_norm: &mut [i16],
    psize_norm_exp: &mut i16,
    psize_inv: &mut [i16],
    stop_band_fr: i16,
) {
    let mut len_out: i16;
    if let Some(part_in) = part_in {
        len_out = 0;
        if sub(stop_band_fr, start_band) > 0 {
            len_out = sub(stop_band_fr, start_band);
            for (i, p) in part_out.iter_mut().take(len_out as usize).enumerate() {
                *p = i as i16;
            }
        }
        for &part in part_in.iter().take(npart_in.max(0) as usize) {
            if sub(part, stop_band) >= 0 {
                break;
            }
            let tmp16 = sub(part, start_band);
            if sub(part, stop_band_fr) >= 0 && tmp16 >= 0 {
                part_out[len_out as usize] = tmp16;
                len_out += 1;
            }
        }
    } else {
        len_out = sub(stop_band, start_band);
        for (i, p) in part_out
            .iter_mut()
            .take(len_out.max(0) as usize)
            .enumerate()
        {
            *p = i as i16;
        }
    }
    *npart_out = len_out;
    getmidbands(
        part_out,
        len_out,
        midband,
        psize,
        psize_norm,
        psize_norm_exp,
        psize_inv,
    );
}

/// `compress_range`: `out = log2(in + 1)` (Q10, at least 1) of energies `in` with exponent
/// `in_exp`.
pub fn compress_range(input: &[i32], in_exp: i16, out: &mut [i16], len: i16) {
    let len = len.max(0) as usize;
    if in_exp >= 0 {
        let one_s = l_shr(1_073_741_824, in_exp);
        let in_exp32 = l_shl(l_deposit_l(add(in_exp, 1)), WORD32_BITS - 1 - 6);
        for i in 0..len {
            let in_s = l_add(l_shr(input[i], 1), one_s);
            let l_tmp = l_add(basop_util_log2(in_s), in_exp32);
            if in_s == 0 {
                out[i] = 0;
            }
            if in_s != 0 {
                out[i] = extract_h(l_tmp);
            }
            if out[i] == 0 {
                out[i] = 1;
            }
        }
    } else {
        let in_exp = sub(in_exp, 1);
        let in_exp32 = l_shl(l_deposit_l(1), WORD32_BITS - 1 - 6);
        for i in 0..len {
            let l_tmp = l_add(
                basop_util_log2(l_add(l_shl(input[i], in_exp), 1_073_741_824)),
                in_exp32,
            );
            if input[i] == 0 {
                out[i] = 0;
            }
            if input[i] != 0 {
                out[i] = extract_h(l_tmp);
            }
            if out[i] == 0 {
                out[i] = 1;
            }
        }
    }
}

/// `expand_range`: `out = 2^in - 1` with a common exponent `out_exp`, the inverse of
/// [`compress_range`].
pub fn expand_range(input: &[i16], out: &mut [i32], out_exp: &mut i16, len: i16) {
    let len = len.max(0) as usize;
    let mut max_val: i16 = 0;
    for &v in &input[..len] {
        max_val = max_val.max(v);
    }
    let max_val2 = max_val;
    let mut s: i16 = 0;
    while max_val >= 0 {
        max_val = sub(max_val, 512); // 0.5 in Q10
        s = add(s, 1);
    }
    let tmp = sub(max_val2, max_val);
    let one_s = l_shr(1_073_741_824, sub(s, 1));
    let tmp32 = l_shr(726_941, s);
    for i in 0..len {
        out[i] = l_sub(basop_util_inv_log2(l_deposit_h(sub(input[i], tmp))), one_s);
        if out[i] == 0 {
            out[i] = tmp32;
        }
    }
    *out_exp = s;
}

/// `bandcombinepow`: combines the `nband` band powers `bandpow` (exponent `exp_bandpow`) into
/// the `npart` partition powers `partpow` (mean over each partition), exponent `exp_partpow`.
pub fn bandcombinepow(
    bandpow: &[i32],
    exp_bandpow: i16,
    nband: i16,
    part: &[i16],
    npart: i16,
    psize_inv: &[i16],
    partpow: &mut [i32],
    exp_partpow: &mut i16,
) {
    let mut fac_tab_exp = [0i16; NPART_SHAPING];
    let smin: i16;
    if sub(nband, npart) == 0 {
        let n = nband.max(0) as usize;
        partpow[..n].copy_from_slice(&bandpow[..n]);
        smin = 0;
    } else {
        let np = (npart.max(0) as usize).min(NPART_SHAPING);
        // Determine the scaling factor for each partition
        let mut prev_part: i16 = -1;
        for p in 0..np {
            let len = sub(part[p], prev_part);
            let from = (prev_part + 1).max(0) as usize;
            fac_tab_exp[p] = get_scale_factor32(&bandpow[from..], len);
            prev_part = part[p];
        }
        let mut s = WORD32_BITS - 1;
        for &f in &fac_tab_exp[..np] {
            s = s.min(f);
        }
        smin = s;
        let mut i: usize = 0;
        for p in 0..np {
            let mut temp: i32 = 0;
            while i as i32 <= i32::from(part[p]) {
                temp = l_add(
                    temp,
                    mpy_32_16_1(l_shl(bandpow[i], fac_tab_exp[p]), psize_inv[p]),
                );
                i += 1;
            }
            partpow[p] = l_shr(temp, sub(fac_tab_exp[p], smin));
        }
    }
    *exp_partpow = sub(exp_bandpow, smin);
}

/// `scalebands`: interpolates the `npart` partition powers `partpow` back to the `nband` band
/// powers `bandpow`, linearly in the log domain between the partitions' midbands (the first
/// `nFFTpart` only when `flag_fft_en` is set).
pub fn scalebands(
    partpow: &[i32],
    part: &[i16],
    npart: i16,
    midband: &[i16],
    n_ff_tpart: i16,
    nband: i16,
    bandpow: &mut [i32],
    flag_fft_en: i16,
) {
    if sub(nband, npart) == 0 {
        let n = npart.max(0) as usize;
        bandpow[..n].copy_from_slice(&partpow[..n]);
        return;
    }
    let mut start_band: i16 = 0;
    let mut start_part: i16 = 0;
    let mut stop_part = n_ff_tpart;
    while sub(start_band, nband) < 0 {
        if stop_part <= 0 || stop_part > npart {
            // The reference would index before part / past the partitions here.
            return;
        }
        let stop_part_m1 = sub(stop_part, 1);
        if flag_fft_en != 0 || sub(start_part, n_ff_tpart) >= 0 {
            if start_part >= stop_part {
                // midband[startPart] would be read past the partitions.
                return;
            }
            scalebands_group(
                partpow, part, midband, start_band, start_part, stop_part, bandpow,
            );
        }
        let next = add(part[stop_part_m1 as usize], 1);
        if next <= start_band && stop_part == npart {
            // No progress: the reference would loop forever.
            return;
        }
        start_band = next;
        start_part = stop_part;
        stop_part = npart;
    }
}

/// One group of partitions of [`scalebands`]: flat up to the first midband, log-linear between
/// midbands, extrapolated after the last one.
fn scalebands_group(
    partpow: &[i32],
    part: &[i16],
    midband: &[i16],
    start_band: i16,
    start_part: i16,
    stop_part: i16,
    bandpow: &mut [i32],
) {
    let stop_part_m1 = (stop_part - 1) as usize;
    let stop_part = stop_part as usize;
    let mut j = start_part as usize;
    let mut i = start_band.max(0) as usize;
    let mut partpow_ld64_m1: i32 = 0;

    // first half partition
    while i as i32 <= i32::from(midband[j]) {
        bandpow[i] = partpow[j];
        i += 1;
    }
    j += 1;
    if j < stop_part {
        partpow_ld64_m1 = basop_util_log2(partpow[j - 1]);
    }

    // inner partitions
    let mut delta: i16 = 0x4000;
    let mut delta_cmp: i16 = 0x4000;
    let mut s1: i16 = 1;
    let mut s: i16 = 1;
    while j < stop_part {
        let nint = sub(midband[j], midband[j - 1]);
        // log-linear interpolation
        let partpow_ld64 = basop_util_log2(partpow[j]);
        let mut tmp = l_sub(partpow_ld64, partpow_ld64_m1);
        tmp = mpy_32_16_1(tmp, get_norm_reciprocal_word16(nint));
        // tmp = log2(delta) in Q25; delta in [1/2, 1] with exponent delta_s
        tmp = l_sub(tmp, 67_108_864);
        let mut delta_s: i16 = 2;
        while tmp > 0 {
            tmp = l_sub(tmp, 33_554_432);
            delta_s = add(delta_s, 1);
        }
        delta_cmp = shl(1, sub(WORD16_BITS - 1, delta_s).max(-15));
        tmp = basop_util_inv_log2(tmp);
        s = norm_l(tmp);
        s1 = sub(delta_s, s);
        delta = round_word(l_shl(tmp, s));
        // Choose scale such that the interpolation start and end point both are representable
        delta_s = sub(norm_l(partpow[j - 1]).min(norm_l(partpow[j])), 1);
        let mut val = l_shl(partpow[j - 1], delta_s);
        while (i as i32) < i32::from(midband[j]) {
            val = l_shl(mpy_32_16_1(val, delta), s1);
            bandpow[i] = l_shr(val, delta_s);
            i += 1;
        }
        bandpow[i] = partpow[j];
        i += 1;
        partpow_ld64_m1 = partpow_ld64;
        j += 1;
    }

    if sub(shr(delta, s), delta_cmp) > 0 {
        delta = 0x4000;
        s1 = 1;
    }

    // last half partition
    let mut val = partpow[stop_part_m1];
    while i as i32 <= i32::from(part[stop_part_m1]) {
        val = l_shl(mpy_32_16_1(val, delta), s1);
        bandpow[i] = val;
        i += 1;
    }
}

/// `getmidbands`: the midband, size, normalised size (exponent `psize_norm_exp`) and inverse
/// size of each of the `npart` partitions with upper bounds `part`.
pub fn getmidbands(
    part: &[i16],
    npart: i16,
    midband: &mut [i16],
    psize: &mut [i16],
    psize_norm: &mut [i16],
    psize_norm_exp: &mut i16,
    psize_inv: &mut [i16],
) {
    let np = npart.max(0) as usize;
    // first half partition
    midband[0] = part[0];
    psize[0] = add(part[0], 1);
    psize_inv[0] = get_norm_reciprocal_word16(psize[0]);
    // inner partitions
    for j in 1..np {
        midband[j] = shr(add(add(part[j - 1], 1), part[j]), 1);
        psize[j] = sub(part[j], part[j - 1]);
        psize_inv[j] = get_norm_reciprocal_word16(psize[j]);
    }
    let shift: i16 = 9;
    *psize_norm_exp = sub(15, shift);
    for j in 0..np {
        psize_norm[j] = shl(psize[j], shift);
    }
}

/// `AnalysisSTFT`: windows the overlap buffer and the new `frameSize` samples of
/// `time_domain_input` (shifted right by `q`) and takes their real FFT into `fft_buffer`
/// (exponent `fft_buffer_exp`).
///
/// `olap_buffer_ana` is the buffer `st.olap_buffer_ana` is an offset into (the decoder's
/// `FdCngDec::olap_buffer_ana`); nothing is done without that offset, which the reference asserts
/// is set. The window is `st.olap_win_ana`.
pub fn analysis_stft(
    time_domain_input: &[i16],
    q: i16,
    fft_buffer: &mut [i32],
    fft_buffer_exp: &mut i16,
    st: &FdCngCom,
    olap_buffer_ana: &mut [i16],
) {
    let Some(olap_at) = st.olap_buffer_ana else {
        return;
    };
    let olap_buffer = &mut olap_buffer_ana[olap_at..];
    let olap_win = st.olap_win_ana;

    *fft_buffer_exp = 1;
    let len = sub(st.fftlen, st.frame_size);
    if len < 0
        || len as usize > FFTLEN2
        || olap_win.len() < (len as usize / 2).max(st.frame_size.max(0) as usize / 2)
    {
        return;
    }
    let len = len as usize;

    // Window the signal
    let len2 = len / 2;
    for i in 0..len2 {
        fft_buffer[i] = l_mult(olap_buffer[i], mult_r(olap_win[i].v.im, 23170));
        fft_buffer[i + len2] = l_mult(
            olap_buffer[i + len2],
            mult_r(olap_win[len2 - 1 - i].v.re, 23170),
        );
    }
    let len2 = shr(st.frame_size, 1).max(0) as usize;
    for i in 0..len2 {
        fft_buffer[i + len] = l_mult(
            shr(time_domain_input[i], q),
            mult_r(olap_win[i].v.re, 23170),
        );
        fft_buffer[i + len + len2] = l_mult(
            shr(time_domain_input[i + len2], q),
            mult_r(olap_win[len2 - 1 - i].v.im, 23170),
        );
    }

    // Perform FFT
    basop_rfft(fft_buffer, st.fftlen, fft_buffer_exp, -1);

    let at = sub(st.frame_size, len as i16).max(0) as usize;
    for i in 0..len {
        olap_buffer[i] = shr(time_domain_input[at + i], q);
    }
}

/// The spectrum [`synthesis_stft`] transforms: a caller's buffer, or the state's own `fftBuffer`
/// (the reference passes `st->fftBuffer` together with `st`).
pub enum StftSpectrum<'a> {
    /// A spectrum outside the state.
    Local(&'a mut [i32]),
    /// `st.fft_buffer`.
    Common,
}

/// The overlap buffer [`synthesis_stft`] adds into: the state's own `olapBufferSynth`, or one
/// outside it (`olapBufferSynth2`, the owning `FdCngDec`'s buffer).
pub enum StftOverlap<'a> {
    /// `st.olap_buffer_synth`.
    Common,
    /// A buffer outside the state.
    External(&'a mut [i16]),
}

/// `SynthesisSTFT`: inverse real FFT of `fft_buffer` (exponent `fft_buffer_exp`), windowed
/// overlap-add into `olap_buffer`, `frameSize` output samples into `time_domain_output`.
/// `tcx_transition` skips the overlap with the previous frame. `gen_exc` 1 or 2 also computes the
/// CNG excitation `st.exc_cng` (the pre-emphasised output through `A_cng`), at the scaling
/// `q_new` (1: given, 2: chosen and written back).
pub fn synthesis_stft(
    fft_buffer: StftSpectrum<'_>,
    mut fft_buffer_exp: i16,
    time_domain_output: &mut [i16],
    olap_buffer: StftOverlap<'_>,
    olap_win: &[PWord16],
    tcx_transition: i16,
    st: &mut FdCngCom,
    gen_exc: i16,
    q_new: &mut i16,
) {
    let FdCngCom {
        fft_buffer: common_fft,
        olap_buffer_synth,
        fftlen,
        frame_size,
        fftlen_shift,
        fftlen_fac,
        a_cng,
        exc_cng,
        ..
    } = st;
    let fft: &mut [i32] = match fft_buffer {
        StftSpectrum::Local(buffer) => buffer,
        StftSpectrum::Common => &mut common_fft[..],
    };
    let olap: &mut [i16] = match olap_buffer {
        StftOverlap::Common => &mut olap_buffer_synth[..],
        StftOverlap::External(buffer) => buffer,
    };
    let (fftlen, frame_size, fftlen_shift, fftlen_fac) =
        (*fftlen, *frame_size, *fftlen_shift, *fftlen_fac);
    let fl = fftlen.max(0) as usize;
    let fs = frame_size.max(0) as usize;
    if fl > fft.len() || fl > olap.len() || 2 * fs > olap.len() {
        return;
    }

    // Perform IFFT
    let mut scale: i16 = 0;
    basop_rfft(fft, fftlen, &mut scale, 1);
    fft_buffer_exp = add(fft_buffer_exp, scale);
    fft_buffer_exp = add(fft_buffer_exp, fftlen_shift);
    let e = fft_buffer_exp.wrapping_sub(15);

    // Perform overlap-add
    olap.copy_within(fs..2 * fs, 0);
    olap[fs..2 * fs].fill(0);

    let len2 = shr(fftlen, 2) as usize;
    let len4 = shr(fftlen, 3) as usize;
    let len3 = len2 + len4;
    let mut len = fs + len4;
    if tcx_transition != 0 {
        for i in 0..len {
            olap[i] = round_word(l_shl(fft[i], e));
        }
    } else {
        for i in 0..len4 {
            olap[i + len4] = add(
                olap[i + len4],
                mult_r(round_word(l_shl(fft[i + len4], e)), olap_win[i].v.im),
            );
            olap[i + 2 * len4] = add(
                olap[i + 2 * len4],
                mult_r(
                    round_word(l_shl(fft[i + 2 * len4], e)),
                    olap_win[len4 - 1 - i].v.re,
                ),
            );
        }
        for i in len3..len {
            olap[i] = round_word(l_shl(fft[i], e));
        }
    }
    for i in 0..len4 {
        olap[i + 5 * len4] = mult_r(round_word(l_shl(fft[i + 5 * len4], e)), olap_win[i].v.re);
        olap[i + 6 * len4] = mult_r(
            round_word(l_shl(fft[i + 6 * len4], e)),
            olap_win[len4 - 1 - i].v.im,
        );
    }
    len += len2;
    for o in olap.iter_mut().take(fl).skip(len) {
        *o = 0;
    }

    // Get the output data
    for i in 0..fs {
        time_domain_output[i] = mult_r(olap[i + len4], fftlen_fac);
    }

    if gen_exc == 1 || gen_exc == 2 {
        // The output with M + 1 samples of history, pre-emphasised, through A_cng
        let mut buf = [0i16; M + 1 + FFTLEN2];
        let n = M + 1 + fs;
        if fs > FFTLEN2 || len4 < M + 1 {
            return;
        }
        for i in 0..n {
            buf[i] = mult_r(olap[i + len4 - M - 1], fftlen_fac);
        }
        let mut tmp = buf[0];
        let lg = (M + fs) as i16;
        if gen_exc == 1 {
            e_util_f_preemph2(q_new.wrapping_sub(1), &mut buf[1..], 22282, lg, &mut tmp);
        } else {
            *q_new = e_util_f_preemph3(&mut buf[1..], 22282, lg, &mut tmp, 1);
        }
        residu3(&a_cng[..], &buf, 1 + M, &mut exc_cng[..], frame_size, 1);
    }
}

/// `mhvals`: the minimum-statistics bias constant `M(d)` for a window of `d` frames (72 or 12),
/// interpolated in `sqrt(d)` between the tabulated points.
pub fn mhvals(d: i16, m: &mut i16) {
    let len = D_ARRAY.len();
    let mut i = 0usize;
    while i < len {
        if sub(d, D_ARRAY[i]) <= 0 {
            break;
        }
        i += 1;
    }
    let j = if i == len {
        i = len - 1;
        i
    } else {
        i.saturating_sub(1)
    };
    if sub(d, D_ARRAY[i]) == 0 {
        *m = M_ARRAY[i];
        return;
    }
    if i == 0 {
        // The reference would read d_array[-1]; d is 12 or 72 at every call site.
        *m = M_ARRAY[0];
        return;
    }
    // d_array[j] < d < d_array[i]
    let mut qj_e: i16 = 15;
    let mut qj_m = l_deposit_h(D_ARRAY[i - 1]);
    let mut qi_e: i16 = 15;
    let mut qi_m = l_deposit_h(D_ARRAY[i]);
    let mut q_e: i16 = 15;
    let mut q_m = l_deposit_h(d);

    qj_m = sqrt32(qj_m, &mut qj_e);
    qi_m = sqrt32(qi_m, &mut qi_e);
    q_m = sqrt32(q_m, &mut q_e);

    let mut tmp1_m = mpy_32_32(qi_m, qj_m);
    let mut tmp1_e = add(qi_e, qj_e);
    let mut shift: i16 = 0;
    tmp1_m = l_deposit_h(basop_util_divide3232_scale(tmp1_m, q_m, &mut shift));
    tmp1_e = sub(tmp1_e, q_e);
    tmp1_e = add(tmp1_e, shift);
    let tmp1_e_in = tmp1_e;
    tmp1_m = basop_util_add_mant32_exp(tmp1_m, tmp1_e_in, l_negate(qj_m), qj_e, &mut tmp1_e);

    let mut tmp2_e: i16 = 0;
    let mut tmp2_m = basop_util_add_mant32_exp(qi_m, qi_e, l_negate(qj_m), qj_e, &mut tmp2_e);
    let tmp1_w16_m_in = round_word(tmp2_m);
    let tmp1_w16_e_in = tmp2_e;
    let mut tmp1_w16_m: i16 = 0;
    let mut tmp1_w16_e: i16 = 0;
    basop_util_divide_mant_exp(
        sub(M_ARRAY[j], M_ARRAY[i]),
        0,
        tmp1_w16_m_in,
        tmp1_w16_e_in,
        &mut tmp1_w16_m,
        &mut tmp1_w16_e,
    );
    tmp2_m = mpy_32_16_1(tmp1_m, tmp1_w16_m);
    tmp2_e = add(tmp1_e, tmp1_w16_e);

    let tmp2_e_in = tmp2_e;
    tmp2_m = basop_util_add_mant32_exp(tmp2_m, tmp2_e_in, l_deposit_h(M_ARRAY[i]), 0, &mut tmp2_e);
    *m = extract_h(tmp2_m);
}

/// `rand_gauss`: an approximately Gaussian random number, the sum of three uniform 16-bit ones
/// shifted up by 14; `seed` advances three times.
pub fn rand_gauss(seed: &mut i16) -> i32 {
    let mut loc_seed = extract_l(l_mac0(13849, *seed, 31821));
    let mut temp = l_deposit_l(loc_seed);

    loc_seed = extract_l(l_mac0(13849, loc_seed, 31821));
    temp = l_msu0(temp, loc_seed, -1);

    loc_seed = extract_l(l_mac0(13849, loc_seed, 31821));
    temp = l_msu0(temp, loc_seed, -1);

    *seed = loc_seed;
    l_shl(temp, WORD16_BITS - 2)
}

/// `lpc_from_spectrum`: LP coefficients `a[0..=lpcorder]` (Q12) of the power spectrum
/// `powspec[0..stop - start]` (exponent `powspec_exp`, bins `start..stop` of an `fftlen` FFT): the
/// spectrum floored at a noise floor `1e-3`, pre-emphasised by `preemph_fac` (Q15; 0 for none),
/// inverse real FFT to the autocorrelation, a 1.0005 white-noise correction on lag 0, then
/// Levinson-Durbin.
pub fn lpc_from_spectrum(
    powspec: &[i32],
    powspec_exp: i16,
    start: i16,
    stop: i16,
    fftlen: i16,
    a: &mut [i16],
    lpcorder: i16,
    preemph_fac: i16,
) {
    let mut fft_buffer = [0i32; 2 * FFTLEN2];
    let mut r = [0i32; 32];
    let mut r_h = [0i16; 32];
    let mut r_l = [0i16; 32];
    let mut scale: i16 = 0;
    let fftlen_us = (fftlen.max(0) as usize).min(2 * FFTLEN2);
    let fftlen2 = shr(fftlen, 1);
    let fftlen4 = shr(fftlen, 2);
    let fftlen8 = shr(fftlen, 3).max(1) as usize;
    let order = (lpcorder.max(0) as usize).min(r.len() - 1);

    // Power Spectrum
    let mut max_val: i32 = 0;
    let len = sub(stop, start).max(0) as usize;
    for &value in &powspec[..len] {
        max_val = max_val.max(l_abs(value));
    }
    let s1 = norm_l(max_val);
    let nf = l_shr_r(1_099_511_680, add(sub(powspec_exp, s1), 9)); // 1e-3f Q40

    let start_us = start.max(0) as usize;
    let stop_us = stop.max(0) as usize;
    let half = (fftlen2.max(0) as usize).min(FFTLEN2);
    for i in 0..half {
        fft_buffer[2 * i] = if i < start_us || i >= stop_us {
            nf
        } else {
            nf.max(l_shl(powspec[i - start_us], s1))
        };
        fft_buffer[2 * i + 1] = l_deposit_l(0);
    }

    fft_buffer[1] = nf;

    // Pre-emphasis
    let table = basop_get_tables(fftlen4).twiddle;
    let tmp = round_word(l_shr(
        l_add(0x4000_0000, l_mult0(preemph_fac, preemph_fac)),
        1,
    ));
    let preemph_fac2 = shr(preemph_fac, 1);
    let re = |i: usize| shr(table[i].v.re, 1);
    let im = |i: usize| shr(table[i].v.im, 1);
    let mut ptr: usize = 0;
    fft_buffer[ptr] = mpy_32_16_1(fft_buffer[ptr], sub(tmp, preemph_fac2));
    ptr += 2;
    for i in 1..fftlen8 {
        fft_buffer[ptr] = mpy_32_16_1(
            fft_buffer[ptr],
            sub(tmp, mult_r(preemph_fac2, add(re(i - 1), re(i)))),
        );
        ptr += 2;
    }
    fft_buffer[ptr] = mpy_32_16_1(
        fft_buffer[ptr],
        sub(
            tmp,
            mult_r(preemph_fac2, add(re(fftlen8 - 1), im(fftlen8 - 1))),
        ),
    );
    ptr += 2;
    for i in 1..fftlen8 {
        fft_buffer[ptr] = mpy_32_16_1(
            fft_buffer[ptr],
            sub(
                tmp,
                mult_r(preemph_fac2, add(im(fftlen8 - i - 1), im(fftlen8 - i))),
            ),
        );
        ptr += 2;
    }
    fft_buffer[ptr] = mpy_32_16_1(fft_buffer[ptr], tmp);
    ptr += 2;
    for i in 1..fftlen8 {
        fft_buffer[ptr] = mpy_32_16_1(
            fft_buffer[ptr],
            add(tmp, mult_r(preemph_fac2, add(im(i - 1), im(i)))),
        );
        ptr += 2;
    }
    fft_buffer[ptr] = mpy_32_16_1(
        fft_buffer[ptr],
        add(
            tmp,
            mult_r(preemph_fac2, add(re(fftlen8 - 1), im(fftlen8 - 1))),
        ),
    );
    ptr += 2;
    for i in 1..fftlen8 {
        fft_buffer[ptr] = mpy_32_16_1(
            fft_buffer[ptr],
            add(
                tmp,
                mult_r(preemph_fac2, add(re(fftlen8 - i - 1), re(fftlen8 - i))),
            ),
        );
        ptr += 2;
    }
    fft_buffer[1] = mpy_32_16_1(fft_buffer[1], add(tmp, preemph_fac2));
    let mut max_val: i32 = 0;
    for &value in &fft_buffer[..fftlen_us] {
        max_val = max_val.max(l_abs(value));
    }
    let s2 = norm_l(max_val);
    for value in &mut fft_buffer[..fftlen_us] {
        *value = l_shl(*value, s2);
    }

    // Autocorrelation
    basop_rfft(&mut fft_buffer, fftlen, &mut scale, 1);

    let mut s3 = get_scale_factor32(&fft_buffer, add(lpcorder, 1));

    for i in 0..=order {
        r[i] = l_shl(fft_buffer[i], s3);
    }

    r[0] = mpy_32_32(r[0], 1_074_278_656); // 1.0005f Q30
    for value in &mut r[1..=order] {
        *value = mpy_32_32(*value, 1_073_741_824); // 1.f Q30
    }
    s3 = get_scale_factor32(&r, add(lpcorder, 1));

    for value in &mut r[..=order] {
        *value = l_shl(*value, s3);
    }

    for i in 0..=order {
        (r_h[i], r_l[i]) = l_extract(r[i]);
    }

    // LPC
    e_lpc_lev_dur(&r_h, &r_l, a, None, lpcorder, None);
}

/// `apply_scale`: add the bit-rate dependent scale (`scaleTable` row of the CNG bandwidth `bwmode`
/// whose `[bitrateFrom, bitrateTo)` holds `bitrate`) to the log-domain gain `scale` (Q23). The
/// reference reads past the table when no row matches; every encoder configuration has one
/// (the table covers 0..64001 for each bandwidth), so such a call leaves `scale` unchanged.
pub fn apply_scale(scale: &mut i32, bwmode: i16, bitrate: i32) {
    for row in &SCALETABLE {
        if sub(bwmode, i16::from(row.bwmode)) == 0
            && l_sub(bitrate, row.bitrate_from) >= 0
            && l_sub(bitrate, row.bitrate_to) < 0
        {
            *scale = l_add(*scale, l_deposit_h(row.scale));
            return;
        }
    }
}

/// What [`fd_cng_fft_noise`] leaves for the caller's CLDFB noise: the shift `sn` applied to the
/// levels, the index of the next unused `cngNoiseLevel` entry, the exponent of the levels after the
/// shift and the exponent of the generated spectrum.
pub struct FftNoise {
    /// `sn`.
    pub sn: i16,
    /// The `cngNoiseLevel` entries consumed.
    pub level: usize,
    /// `cngNoiseLevelExp` after the parity adjustment.
    pub cng_noise_level_exp: i16,
    /// `fftBufferExp`.
    pub fft_buffer_exp: i16,
}

/// The Gaussian noise of `generateComfortNoise_enc` / `_dec` in the FFT bins `start_band..stop_ff_tbin`
/// (real and imaginary parts, amplitude `sqrt(cngNoiseLevel)` per bin; DC real only when
/// `start_band` is 0; Nyquist discarded), zero elsewhere, into `fft_buffer`.
pub fn fd_cng_fft_noise(st: &mut FdCngCom, start_band: i16, stop_ff_tbin: i16) -> FftNoise {
    let mut cng_noise_level_exp = st.cng_noise_level_exp;
    let mut level: usize = 0;

    // Generate Gaussian random noise in real and imaginary parts of the FFT bins; amplitudes are
    // adjusted to the estimated noise level cngNoiseLevel in each bin; format Q3.29
    let mut sn: i16 = 0;
    if cng_noise_level_exp & 1 != 0 {
        sn = add(sn, 1);
        cng_noise_level_exp = add(cng_noise_level_exp, sn);
    }

    let rand_gauss_exp = CNG_RAND_GAUSS_SHIFT;
    let mut cnt = sub(stop_ff_tbin, start_band);
    let mut ptr_r: usize;
    if start_band == 0 {
        // DC component in FFT
        let mut s: i16 = 0;
        let sqrt_noise_level = sqrt32(l_shr(st.cng_noise_level[level], sn), &mut s);
        st.fft_buffer[0] = l_shl(mpy_32_32(rand_gauss(&mut st.seed), sqrt_noise_level), s);
        // Nyquist frequency is discarded
        st.fft_buffer[1] = l_deposit_l(0);
        level += 1;
        ptr_r = 2;
        cnt = sub(cnt, 1);
    } else {
        let start_band2 = shl(start_band, 1).max(0) as usize;
        st.fft_buffer[..start_band2].fill(0);
        ptr_r = start_band2;
    }

    sn = add(sn, 1);
    for _ in 0..cnt.max(0) {
        let mut s: i16 = 0;
        let sqrt_noise_level = sqrt32(l_shr(st.cng_noise_level[level], sn), &mut s);
        // Real part in FFT bins
        st.fft_buffer[ptr_r] = l_shl(mpy_32_32(rand_gauss(&mut st.seed), sqrt_noise_level), s);
        // Imaginary part in FFT bins
        st.fft_buffer[ptr_r + 1] = l_shl(mpy_32_32(rand_gauss(&mut st.seed), sqrt_noise_level), s);
        ptr_r += 2;
        level += 1;
    }

    // Remaining FFT bins are set to zero
    let stop_ff_tbin2 = shl(stop_ff_tbin, 1).max(0) as usize;
    let fl = (st.fftlen.max(0) as usize).min(st.fft_buffer.len());
    if stop_ff_tbin2 < fl {
        st.fft_buffer[stop_ff_tbin2..fl].fill(0);
    }

    FftNoise {
        sn,
        level,
        cng_noise_level_exp,
        fft_buffer_exp: add(shr(cng_noise_level_exp, 1), rand_gauss_exp),
    }
}

/// The LP-CNG excitation energy update of `generateComfortNoise_enc` / `_dec`:
/// `lp_ener = 0.8·lp_ener + 0.2·2^(log2(energy of exc_cng) - attenuation)` (Q6), the energy taken
/// over the `l_frame` samples of `exc_cng` at the excitation scaling `q_exc`, attenuated by the
/// bit-rate adapted `ENR_ATT_fx[cng_mode]` for a WB input (`cng_mode` < 0 takes the last entry) or
/// by 1.5 (Q8) above it.
pub fn fd_cng_lp_ener_update(
    exc_cng: &[i16],
    l_frame: i16,
    q_exc: i16,
    bwidth: i16,
    cng_mode: i16,
    lp_ener: &mut i32,
    flags: &mut StlFlags,
) {
    // calculate the residual signal energy: enr = dotp(exc_cng, exc_cng, frameSize) / frameSize
    let mut exp: i16 = 0;
    let mut lener = dot_product_sq16_hq(1, exc_cng, l_frame, &mut exp, flags);
    exp = add(sub(shl(sub(15, q_exc), 1), 8), exp); // 8 = log2(256)

    // convert log2 of residual signal energy: (float)log10( enr + 0.1f ) / (float)log10( 2.0f )
    lener = basop_util_log2(lener);
    lener = l_add(
        lener,
        l_shl(l_deposit_l(exp), WORD32_BITS - 1 - LD_DATA_SCALE),
    ); // Q25
    if l_frame == L_FRAME16K {
        lener = l_sub(lener, 10_802_114); // log2(320) = 8.3219280949f, 0.3219280949f Q25
    }
    // decrease the energy in case of WB input
    if sub(bwidth, NB) != 0 {
        let att = if sub(bwidth, WB) == 0 {
            if cng_mode >= 0 {
                // Bitrate adapted attenuation
                let index = (cng_mode as usize).min(ENR_ATT_FX.len() - 1);
                l_shl(l_deposit_l(ENR_ATT_FX[index]), 17)
            } else {
                // Use least attenuation for higher bitrates
                l_shl(l_deposit_l(ENR_ATT_FX[4]), 17)
            }
        } else {
            384 << 17 // 1.5 Q8<<17=Q25
        };
        lener = l_sub(lener, att);
    }
    // lp_ener = 0.8f * lp_ener + 0.2f * pow( 2.0f, enr )
    lener = basop_util_pow2(lener, 6, &mut exp);
    lener = mult_32_16(lener, 6554); // 0.2f Q15
    exp = sub(25, exp);
    lener = l_shr(lener, exp); // Q6
    *lp_ener = l_add(mult_32_16(*lp_ener, 26214), lener); // 0.8f Q15, Q6
}

/// The MODE2 transition from an active ACELP frame of `generateComfortNoise_enc` / `_dec`: random
/// noise at the energy of the last half frame's excitation `old_exc`, through the last LP filter
/// `old_aq` (Q12) with the synthesis memory `old_syn_pe` and the de-emphasis memory `old_syn`,
/// faded in over the overlap of `timeDomainBuffer`. The scaling of the deemphasized signals is Q0,
/// of the excitation `q_exc` and of the preemphasized signals `q_syn`.
pub fn fd_cng_acelp_overlap(
    st: &mut FdCngCom,
    old_aq: &[i16],
    old_exc: &[i16],
    old_syn_pe: &[i16],
    old_syn: i16,
    preemph_fac: i16,
    q_exc: i16,
    q_syn: i16,
) {
    let mut noise = [0i16; 640];
    let mut old_syn_pe_tmp = [0i16; 16];
    let mut seed_loc = st.seed;
    let n = st.frame_size;
    let n2 = shr(st.frame_size, 1);
    let nu = (n.max(0) as usize).min(noise.len());

    let lpcorder = M as i16;

    // shift to be in the range of values supported by getNormReciprocalWord16()
    let n8 = shr(n2, CNG_NORM_RECIPROCAL_RANGE_SHIFT);

    let norm_fac_e = get_norm_reciprocal_word16(n8);
    let norm_shift_e = basop_util_norm_s_bands2shift(n8);
    let norm_shift_em1 = sub(norm_shift_e, 1);
    let mut norm_shift_p2 = add(norm_shift_e, CNG_NORM_RECIPROCAL_RANGE_SHIFT);

    let n2u = n2.max(0) as usize;
    let mut old_exc_ener = l_shr(l_mult(old_exc[0], old_exc[0]), norm_shift_p2);
    for &x in &old_exc[1..n2u] {
        old_exc_ener = l_add(old_exc_ener, l_shr(l_mult(x, x), norm_shift_p2));
    }
    old_exc_ener = l_shl(
        mpy_32_16_1(old_exc_ener, shl(norm_fac_e, norm_shift_em1)),
        1,
    );

    let mut old_exc_ener_exp: i16 = 0;
    old_exc_ener = sqrt32(old_exc_ener, &mut old_exc_ener_exp);
    old_exc_ener_exp = add(old_exc_ener_exp, sub(15, q_exc));

    // shift to be in the range of values supported by getNormReciprocalWord16()
    let n4 = shr(n, CNG_NORM_RECIPROCAL_RANGE_SHIFT);

    let norm_fac_g = get_norm_reciprocal_word16(n4);
    let norm_shift_g = basop_util_norm_s_bands2shift(n4);
    let norm_shift_gm1 = sub(norm_shift_g, 1);
    norm_shift_p2 = add(norm_shift_g, CNG_NORM_RECIPROCAL_RANGE_SHIFT);

    let mut gain = l_deposit_l(0);
    for value in &mut noise[..nu] {
        let noise32 = rand_gauss(&mut seed_loc);
        *value = extract_h(noise32);
        gain = l_add(gain, l_shr(l_mult(*value, *value), norm_shift_p2));
    }
    gain = l_shl(mpy_32_16_1(gain, shl(norm_fac_g, norm_shift_gm1)), 1);

    let mut gain_exp = 2 * CNG_RAND_GAUSS_SHIFT;
    gain = isqrt32(gain, &mut gain_exp);

    gain = mpy_32_32(old_exc_ener, gain);
    let gain16 = extract_h(gain);

    gain_exp = add(old_exc_ener_exp, gain_exp);
    let noise_exp = add(CNG_RAND_GAUSS_SHIFT, gain_exp);

    let s = sub(15 - NOISE_HEADROOM, noise_exp);
    for value in &mut noise[..nu] {
        *value = shr(mult(*value, gain16), s);
    }

    let s = sub(15 - NOISE_HEADROOM, sub(15, q_syn));
    for i in 0..lpcorder as usize {
        old_syn_pe_tmp[i] = shr(old_syn_pe[i], s);
    }

    e_util_synthesis_in_place(0, old_aq, &mut noise, n, &mut old_syn_pe_tmp, 0, lpcorder);

    let mut tmp = old_syn;

    e_util_deemph2(NOISE_HEADROOM, &mut noise, preemph_fac, n, &mut tmp);

    let n4u = n4.max(0) as usize;
    let win = st.olap_win_syn;
    for i in 0..n4u {
        let tmp = mult(noise[i], win[i].v.re);
        st.time_domain_buffer[i] = add(st.time_domain_buffer[i], tmp);
        let tmp = mult(noise[i + n4u], win[n4u - 1 - i].v.im);
        st.time_domain_buffer[i + n4u] = add(st.time_domain_buffer[i + n4u], tmp);
    }
}

/// `msvq_decoder`: the multi-stage VQ reconstruction `uq[0..n]` (Q9.7), the sum over `stages`
/// stages of codebook `cb[s]`'s vector `idx[s]` (vectors `max_n` apart). An index beyond its
/// codebook (the indices are bitstream fields sized to the codebooks) contributes nothing.
// indices mirror the reference's pointer walks
#[allow(clippy::needless_range_loop, clippy::explicit_counter_loop)]
pub fn msvq_decoder(cb: &[&[i16]], stages: i16, n: i16, max_n: i16, idx: &[i16], uq: &mut [i16]) {
    let n_us = n.max(0) as usize;
    let stages = (stages.max(0) as usize).min(cb.len());
    let entry = |s: usize, offset: i16, i: usize| -> i16 {
        usize::try_from(offset)
            .ok()
            .and_then(|offset| cb[s].get(offset + i))
            .copied()
            .unwrap_or(0)
    };

    let offset = i_mult(idx[0], max_n);
    for (i, value) in uq.iter_mut().take(n_us).enumerate() {
        *value = entry(0, offset, i);
    }

    for s in 1..stages {
        let offset = i_mult(idx[s], max_n);
        for (i, value) in uq.iter_mut().take(n_us).enumerate() {
            *value = add(*value, entry(s, offset, i));
        }
    }
}

/// `FdCng_exc`: the comfort-noise LP filter and excitation of an FD-CNG frame in the ACELP core.
/// `Aq` gets the CNG filter `A_cng` in every subframe, `lsp_new` / `lsf_new` its LSP / LSF
/// representation, `lsp_cng` the running low-pass of the LSPs (re-initialised from `lsp_old` on the
/// first CNG frame, `first_cng == 0`), `exc` and `exc2` the generated excitation and `bwe_exc` it
/// interpolated to the BWE rate (5/2 at 12.8 kHz, 4/2 at 16 kHz). `cng_mode` is set to -1.
pub fn fd_cng_exc(
    hs: &FdCngCom,
    cng_mode: &mut i16,
    l_frame: i16,
    lsp_old: &[i16],
    first_cng: i16,
    lsp_cng: &mut [i16],
    aq: &mut [i16],
    lsp_new: &mut [i16],
    lsf_new: &mut [i16],
    exc: &mut [i16],
    exc2: &mut [i16],
    bwe_exc: &mut [i16],
) {
    *cng_mode = -1;

    for i in 0..(l_frame / L_SUBFR).max(0) as usize {
        aq[i * (M + 1)..(i + 1) * (M + 1)].copy_from_slice(&hs.a_cng[..M + 1]);
    }

    e_lpc_a_lsp_conversion(aq, lsp_new, lsp_old, M as i16);

    if first_cng == 0 {
        lsp_cng[..M].copy_from_slice(&lsp_old[..M]);
    }
    for i in 0..M {
        // AR low-pass filter
        // Q15 (15 + 15 + 1 - 16)
        lsp_cng[i] = mac_r(
            l_mult(CNG_ISF_FACT_FX, lsp_cng[i]),
            (32768 - i32::from(CNG_ISF_FACT_FX)) as i16,
            lsp_new[i],
        );
    }

    if sub(l_frame, L_FRAME16K) == 0 {
        lsp2lsf(lsp_new, lsf_new, M as i16, i32::from(INT_FS_16K_FX));
    } else {
        e_lpc_lsp_lsf_conversion(lsp_new, lsf_new, M as i16);
    }
    let frame = l_frame.max(0) as usize;
    exc[..frame].copy_from_slice(&hs.exc_cng[..frame]);
    exc2[..frame].copy_from_slice(&hs.exc_cng[..frame]);

    if sub(l_frame, L_FRAME) == 0 {
        interp_code_5over2(exc2, bwe_exc, l_frame);
    } else {
        interp_code_4over2(exc2, bwe_exc, l_frame);
    }
}
