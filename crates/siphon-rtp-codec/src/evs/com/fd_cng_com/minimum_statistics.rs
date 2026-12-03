//! TS 26.442 `lib_com/fd_cng_com.c`: noise power estimation by minimum statistics (Martin) for the
//! FD-CNG, split from the parent module to keep it under the file size gate.

use crate::evs::basop::{mpy_32_16_1, mpy_32_16_r, mpy_32_32};
use crate::evs::com::basop_util::{
    basop_util_divide3232_uu_1616_scale, basop_util_inv_log2, basop_util_log2, dotp_s, sqrt32,
};
use crate::evs::com::tools::copy_scale_sig_32_16;
use crate::evs::dec::state::FdCngCom;
use crate::evs::rom::{MSNOISESLOPEMAX, MSQEQINVAV_THRESH};
use crate::itu::basic_ops::{
    abs_s, add, l_abs, l_add, l_deposit_h, l_deposit_l, l_mac, l_msu, l_mult, l_shl, l_shr, l_sub,
    mult_r, norm_l, norm_s, round_word, shl, sub,
};
use crate::itu::stl2009::i_mult;

use super::{MAX_32, MSBUFLEN, MSNUMSUBFR, MSSUBFRLEN, NPART_SHAPING, WORD16_BITS, WORD32_BITS};

/// The per-partition arrays `minimum_statistics` works on, gathered so its stages can be split.
struct MsBuffers<'a> {
    psize: &'a [i16],
    ms_periodog: &'a [i16],
    ms_noise_floor: &'a mut [i16],
    ms_noise_est: &'a mut [i16],
    ms_alpha: &'a mut [i32],
    ms_psd: &'a mut [i16],
    ms_psd_first_moment: &'a mut [i16],
    ms_psd_second_moment: &'a mut [i32],
    ms_min_buf: &'a mut [i32],
    ms_bmin_win: &'a mut [i32],
    ms_bmin_sub_win: &'a mut [i32],
    ms_current_min: &'a mut [i32],
    ms_current_min_out: &'a mut [i32],
    ms_current_min_sub_window: &'a mut [i32],
    ms_local_min_flag: &'a mut [i16],
    ms_new_min_flag: &'a mut [i16],
}

/// `minimum_statistics`: noise power estimation by minimum statistics (Martin), on the
/// log-compressed periodogram `ms_periodog` of `len` partitions (`len_fft` of them from the FFT,
/// the rest from the CLDFB). Updates the estimate `ms_noise_est` and every tracking buffer.
pub fn minimum_statistics(
    len: i16,
    len_fft: i16,
    psize: &[i16],
    ms_periodog: &[i16],
    ms_noise_floor: &mut [i16],
    ms_noise_est: &mut [i16],
    ms_alpha: &mut [i32],
    ms_psd: &mut [i16],
    ms_psd_first_moment: &mut [i16],
    ms_psd_second_moment: &mut [i32],
    ms_min_buf: &mut [i32],
    ms_bmin_win: &mut [i32],
    ms_bmin_sub_win: &mut [i32],
    ms_current_min: &mut [i32],
    ms_current_min_out: &mut [i32],
    ms_current_min_sub_window: &mut [i32],
    ms_local_min_flag: &mut [i16],
    ms_new_min_flag: &mut [i16],
    ms_periodog_buf: &mut [i16],
    ms_periodog_buf_ptr: &mut i16,
    st: &mut FdCngCom,
) {
    let lenu = len.max(0) as usize;
    if lenu > NPART_SHAPING || len_fft < 0 || len_fft > len {
        return;
    }
    let mut b = MsBuffers {
        psize,
        ms_periodog,
        ms_noise_floor,
        ms_noise_est,
        ms_alpha,
        ms_psd,
        ms_psd_first_moment,
        ms_psd_second_moment,
        ms_min_buf,
        ms_bmin_win,
        ms_bmin_sub_win,
        ms_current_min,
        ms_current_min_out,
        ms_current_min_sub_window,
        ms_local_min_flag,
        ms_new_min_flag,
    };

    if sub(st.ms_fr_cnt_init_counter, st.ms_fr_cnt_init_thresh) < 0 {
        minimum_statistics_init(len, len_fft, &mut b, st);
    } else {
        // Consider the FFT and CLDFB bands separately
        let mut cnt: usize = 0;
        let mut start: i16 = 0;
        let mut stop = len_fft;
        let mut totsize = sub(st.stop_ff_tbin, st.start_band);
        while sub(stop, start) > 0 {
            let (s, e) = (start as usize, stop as usize);
            minimum_statistics_smooth(cnt, s, e, &mut b, st);
            minimum_statistics_bias(cnt, s, e, totsize, &mut b, st);
            start = stop;
            stop = len;
            totsize = sub(st.stop_band, st.stop_ff_tbin);
            cnt += 1;
        }
        minimum_statistics_track(len, len_fft, &mut b, st);
        minimum_statistics_offset(len, len_fft, cnt, &mut b, st);

        // Increment frame counter at init and/or update the buffer pointer
        if sub(st.ms_fr_cnt, MSSUBFRLEN) == 0 {
            st.ms_fr_cnt = 1;
            st.ms_min_buffer_ptr = add(st.ms_min_buffer_ptr, 1);
            if sub(st.ms_min_buffer_ptr, MSNUMSUBFR) == 0 {
                st.ms_min_buffer_ptr = 0;
            }
        } else {
            st.ms_fr_cnt = add(st.ms_fr_cnt, 1);
        }

        // Smooth noise estimate during the CNG phases
        for j in 0..lenu {
            b.ms_noise_est[j] = round_word(l_mac(
                l_mult(31130, b.ms_noise_est[j]),
                1638,
                b.ms_noise_floor[j],
            ));
        }
    }

    // Collect buffers
    let at = lenu * (*ms_periodog_buf_ptr).max(0) as usize;
    if at + lenu > ms_periodog_buf.len() || MSBUFLEN as usize * lenu > ms_periodog_buf.len() {
        return;
    }
    ms_periodog_buf[at..at + lenu].copy_from_slice(&ms_periodog[..lenu]);
    *ms_periodog_buf_ptr = add(*ms_periodog_buf_ptr, 1);
    if sub(*ms_periodog_buf_ptr, MSBUFLEN) == 0 {
        *ms_periodog_buf_ptr = 0;
    }

    // Upper limit the noise floors with the averaged input energy
    for j in 0..lenu {
        let mut scalar = l_mult(ms_periodog_buf[j], 6554); // 0.2 in Q15
        let mut i = j + lenu;
        while i < MSBUFLEN as usize * lenu {
            scalar = l_mac(scalar, ms_periodog_buf[i], 6554);
            i += lenu;
        }
        let scalar16 = round_word(scalar);
        if sub(b.ms_noise_est[j], scalar16) > 0 {
            b.ms_noise_est[j] = scalar16;
        }
    }
}

/// `minimum_statistics`, the initial frames: everything starts from the periodogram.
fn minimum_statistics_init(len: i16, len_fft: i16, b: &mut MsBuffers<'_>, st: &mut FdCngCom) {
    let lenu = len as usize;
    let lf = len_fft as usize;
    let len2 = i_mult(MSNUMSUBFR, len).max(0) as usize;
    b.ms_psd[..lenu].copy_from_slice(&b.ms_periodog[..lenu]);
    b.ms_noise_floor[..lenu].copy_from_slice(&b.ms_periodog[..lenu]);
    b.ms_noise_est[..lenu].copy_from_slice(&b.ms_periodog[..lenu]);
    b.ms_psd_first_moment[..lenu].copy_from_slice(&b.ms_periodog[..lenu]);
    b.ms_psd_second_moment[..lenu].fill(0);
    st.ms_periodog_sum[0] = dotp_s(b.ms_periodog, b.psize, len_fft, 4);
    st.ms_psd_sum[0] = st.ms_periodog_sum[0];
    if sub(len_fft, len) < 0 {
        st.ms_periodog_sum[1] = dotp_s(&b.ms_periodog[lf..], &b.psize[lf..], sub(len, len_fft), 4);
        st.ms_psd_sum[1] = st.ms_periodog_sum[1];
    }
    // Increment frame counter at init
    // Some frames are sometimes zero at init => do not count them
    if sub(b.ms_periodog[0], st.init_old) < 0 {
        b.ms_current_min_out[..lenu].fill(MAX_32);
        b.ms_current_min[..lenu].fill(MAX_32);
        b.ms_min_buf[..len2].fill(MAX_32);
        b.ms_current_min_sub_window[..lenu].fill(MAX_32);
        st.ms_fr_cnt_init_counter = add(st.ms_fr_cnt_init_counter, 1);
    }
    st.init_old = b.ms_periodog[0];
}

/// `minimum_statistics`, per band group: the correction factor, the optimal smoothing parameter
/// and the smoothed PSD.
fn minimum_statistics_smooth(
    cnt: usize,
    start: usize,
    stop: usize,
    b: &mut MsBuffers<'_>,
    st: &mut FdCngCom,
) {
    let current_len = (stop - start) as i16;
    let ms_alpha_cor_alpha: i16 = 22938; // 0.7 Q15
    let ms_alpha_cor_alpha2: i16 = 9830; // 0.3 Q15

    // Compute smoothed correction factor for the PSD smoothing
    st.ms_periodog_sum[cnt] = dotp_s(&b.ms_periodog[start..], &b.psize[start..], current_len, 4);
    if st.ms_periodog_sum[cnt] == 0 {
        st.ms_alpha_cor[cnt] = mpy_32_16_1(st.ms_alpha_cor[cnt], ms_alpha_cor_alpha);
    } else {
        // calculate scalar2 = msPeriodogSum²/(msPsdSum - msPeriodogSum)² normalised
        let s1 = norm_l(st.ms_periodog_sum[cnt]);
        let ms_periodog_sum16 = round_word(l_shl(st.ms_periodog_sum[cnt], s1));
        let mut scalar = l_mult(ms_periodog_sum16, ms_periodog_sum16);

        let mut scalar2 = l_abs(l_sub(st.ms_psd_sum[cnt], st.ms_periodog_sum[cnt]));
        let mut s2 = WORD32_BITS - 1;
        if scalar2 != 0 {
            s2 = norm_l(scalar2);
        }
        let scalar216 = round_word(l_shl(scalar2, s2));
        scalar2 = l_mult(scalar216, scalar216);

        // calculate scalar3 = scalar + scalar2 aligned
        let tmp16_1 = sub(s1, s2);
        let tmp16 = shl(abs_s(tmp16_1), 1).min(WORD32_BITS - 1);
        if tmp16_1 < 0 {
            scalar2 = l_shr(scalar2, tmp16);
        }
        if tmp16_1 > 0 {
            scalar = l_shr(scalar, tmp16);
        }
        scalar = l_shr(scalar, 1);
        scalar2 = l_shr(scalar2, 1);
        let scalar3 = l_add(scalar, scalar2);

        // calculate scalar/scalar3
        let mut s3: i16 = 0;
        let mut scalar16 = basop_util_divide3232_uu_1616_scale(scalar, scalar3, &mut s3);
        s3 = s3.max(-(WORD16_BITS - 1));
        scalar16 = shl(scalar16, s3);
        scalar16 = scalar16.max(ms_alpha_cor_alpha2);

        st.ms_alpha_cor[cnt] = l_add(
            mpy_32_16_1(st.ms_alpha_cor[cnt], ms_alpha_cor_alpha),
            l_mult(scalar16, ms_alpha_cor_alpha2),
        );
    }

    // Compute SNR
    let snr = dotp_s(
        &b.ms_noise_floor[start..],
        &b.psize[start..],
        current_len,
        4,
    );
    let ms_alpha_hat_min2 = if l_sub(l_shr(mpy_32_16_1(st.ms_psd_sum[cnt], 18431), 13), snr) > 0 {
        let tmp0 = basop_util_log2(st.ms_psd_sum[cnt]);
        let mut tmp1 = basop_util_log2(snr);
        tmp1 = l_sub(tmp0, tmp1);
        tmp1 = mpy_32_16_1(tmp1, -10240);
        basop_util_inv_log2(tmp1)
    } else {
        107_374_184 // 0.05 Q31
    };

    let scalar = mpy_32_16_1(st.ms_alpha_cor[cnt], 31457); // 0.96 Q15
    for j in start..stop {
        // Compute optimal smoothing parameter for the PSD estimation
        if scalar == 0 || b.ms_noise_floor[j] == 0 {
            b.ms_alpha[j] = ms_alpha_hat_min2;
        } else {
            // calculate scalar2 = msNoiseFloor² normalised
            let mut s1 = WORD16_BITS - 1;
            if b.ms_noise_floor[j] != 0 {
                s1 = norm_s(b.ms_noise_floor[j]);
            }
            let ms_noise_floor16 = shl(b.ms_noise_floor[j], s1);
            let mut scalar2 = l_mult(ms_noise_floor16, ms_noise_floor16);

            // calculate scalar3 = (msPsd - msNoiseFloor)² normalised
            let mut scalar316 = abs_s(sub(b.ms_psd[j], b.ms_noise_floor[j]));
            let mut s2 = WORD16_BITS - 1;
            if scalar316 != 0 {
                s2 = norm_s(scalar316);
            }
            scalar316 = shl(scalar316, s2);
            let mut scalar3 = l_mult(scalar316, scalar316);

            // calculate scalar3 = scalar2 + scalar3 aligned
            let tmp16_1 = sub(s1, s2);
            let tmp16 = shl(abs_s(tmp16_1), 1).min(WORD32_BITS - 1);
            if tmp16_1 < 0 {
                scalar3 = l_shr(scalar3, tmp16);
            }
            if tmp16_1 > 0 {
                scalar2 = l_shr(scalar2, tmp16);
            }
            scalar2 = l_shr(scalar2, 1);
            scalar3 = l_shr(scalar3, 1);
            scalar3 = l_add(scalar2, scalar3);

            // calculate scalar2/scalar3
            let mut s3: i16 = 0;
            let tmp16 = basop_util_divide3232_uu_1616_scale(scalar2, scalar3, &mut s3);
            scalar2 = mpy_32_16_1(scalar, tmp16);
            s3 = s3.max(-(WORD32_BITS - 1));
            scalar2 = l_shl(scalar2, s3);
            b.ms_alpha[j] = scalar2.max(ms_alpha_hat_min2);
        }

        // Compute the PSD (smoothed periodogram) in each band
        b.ms_psd[j] = round_word(l_add(
            mpy_32_16_1(b.ms_alpha[j], b.ms_psd[j]),
            mpy_32_16_1(l_sub(MAX_32, b.ms_alpha[j]), b.ms_periodog[j]),
        ));
    }
    st.ms_psd_sum[cnt] = dotp_s(&b.ms_psd[start..], &b.psize[start..], current_len, 4);
}

/// `minimum_statistics`, per band group: the PSD's first and second moments, the bias
/// corrections and the new minima.
fn minimum_statistics_bias(
    cnt: usize,
    start: usize,
    stop: usize,
    totsize: i16,
    b: &mut MsBuffers<'_>,
    st: &mut FdCngCom,
) {
    let ms_m_win = st.ms_m_win;
    let ms_m_subwin = st.ms_m_subwin;
    let mut qeq_inv_av: i32 = 0;

    // scalar: 2.12 - 2·msM_win, scalar2: 2.75 - 2·msM_subwin, Q29
    let tmp: i32 = 1_191_182_336;
    let scalar = l_sub(tmp, l_mult(round_word(tmp), ms_m_win));
    let tmp: i32 = 1_476_395_008;
    let scalar2 = l_sub(tmp, l_mult(round_word(tmp), ms_m_subwin));

    for j in start..stop {
        // Compute the first and second moments of the PSD
        let mut tmp = b.ms_alpha[j].min(1_920_767_767);
        let mut s1 = WORD32_BITS - 1;
        if tmp != 0 {
            s1 = norm_l(tmp);
        }
        let s2 = shl(s1, 1).min(WORD32_BITS - 1);

        // beta = msAlpha²
        let tmp16 = round_word(l_shl(tmp, s1));
        let beta = mult_r(tmp16, tmp16);

        // scalar3 = msPsd - msPsdFirstMoment, normalised
        let mut scalar3 = l_sub(
            l_deposit_l(b.ms_psd[j]),
            l_deposit_l(b.ms_psd_first_moment[j]),
        );
        let s3 = norm_l(scalar3);
        scalar3 = l_shl(scalar3, s3);

        // msPsdFirstMoment = beta·msPsdFirstMoment + (1 - beta)·msPsd
        tmp = l_msu(l_mult(beta, b.ms_psd_first_moment[j]), beta, b.ms_psd[j]);
        b.ms_psd_first_moment[j] = add(round_word(l_shr(tmp, s2)), b.ms_psd[j]);

        // msPsdSecondMoment = beta·msPsdSecondMoment + (1 - beta)·scalar3²
        let tmp0 = l_shr(mpy_32_16_r(b.ms_psd_second_moment[j], beta), s2);
        let mut tmp1 = mpy_32_32(scalar3, scalar3);
        tmp1 = l_shr(
            l_sub(tmp1, l_shr(mpy_32_16_r(tmp1, beta), s2)),
            sub(shl(s3, 1), 32),
        );
        b.ms_psd_second_moment[j] = l_add(tmp0, tmp1);

        // Compute the bias correction Bmin for the minimum estimation
        let mut qeq_inv: i16 = 6554; // 0.2 Q15
        if b.ms_noise_floor[j] != 0 {
            let tmp = l_mult(b.ms_noise_floor[j], b.ms_noise_floor[j]);
            let mut s: i16 = 0;
            let tmp16 = basop_util_divide3232_uu_1616_scale(b.ms_psd_second_moment[j], tmp, &mut s);
            // Q15 with exponent s, the scaled 2·msPsdSecondMoment/msNoiseFloor²
            s = sub(s, 1).clamp(-(WORD16_BITS - 1), WORD16_BITS - 1);
            if s < 0 {
                qeq_inv = shl(tmp16, s);
            }
            qeq_inv = qeq_inv.min(6554);
        }
        qeq_inv_av = l_add(qeq_inv_av, l_mult(qeq_inv, b.psize[j]));

        // msBminWin = 1 + (msM_win - 1)·2·QeqInv/(1 - msM_win·QeqInv), Q27
        let tmp0 = mpy_32_16_1(scalar, qeq_inv);
        let tmp1 = l_sub(1_073_741_824, l_mult(ms_m_win, qeq_inv));
        let mut s: i16 = 0;
        let tmp16 = basop_util_divide3232_uu_1616_scale(tmp0, tmp1, &mut s);
        b.ms_bmin_win[j] = l_add(134_217_728, l_shl(l_deposit_h(tmp16), add(s, 7 - 4)));

        let tmp0 = mpy_32_16_1(scalar2, qeq_inv);
        let tmp1 = l_sub(1_073_741_824, l_mult(ms_m_subwin, qeq_inv));
        let tmp16 = basop_util_divide3232_uu_1616_scale(tmp0, tmp1, &mut s);
        b.ms_bmin_sub_win[j] = l_add(134_217_728, l_shl(l_deposit_h(tmp16), s));
    }

    let mut s: i16 = 0;
    let inv_totsize = basop_util_divide3232_uu_1616_scale(1, i32::from(totsize), &mut s);
    qeq_inv_av = mpy_32_16_1(qeq_inv_av, inv_totsize);
    qeq_inv_av = l_shl(qeq_inv_av, s);
    st.ms_qeq_inv_av[cnt] = qeq_inv_av;

    // New minimum?
    let mut s: i16 = 6 + 2 * 2; // exponent of QeqInvAv
    let mut bmin_corr = mpy_32_16_1(sqrt32(qeq_inv_av, &mut s), 17367); // 2.12·sqrt
    bmin_corr = l_shl(bmin_corr, sub(s, 1));
    bmin_corr = l_add(bmin_corr, 1_073_741_824); // 1 + ..., Q30

    for j in start..stop {
        let scalar = mpy_32_16_1(bmin_corr, b.ms_psd[j]);
        let scalar2 = mpy_32_32(scalar, b.ms_bmin_win[j]);
        b.ms_new_min_flag[j] = 0;
        if l_sub(scalar2, b.ms_current_min[j]) < 0 {
            b.ms_new_min_flag[j] = 1;
            // The minimum over the window, and over the sub-window
            b.ms_current_min[j] = scalar2;
            b.ms_current_min_sub_window[j] = l_shl(mpy_32_32(scalar, b.ms_bmin_sub_win[j]), 5);
        }
    }

    // This is used later to identify local minima
    if sub(st.ms_fr_cnt, MSSUBFRLEN) >= 0 {
        let mut i = 0;
        while i < 3 {
            if l_sub(
                st.ms_qeq_inv_av[cnt],
                l_shr(l_deposit_h(MSQEQINVAV_THRESH[i]), 6),
            ) < 0
            {
                break;
            }
            i += 1;
        }
        st.ms_slope[cnt] = MSNOISESLOPEMAX[i];
    }
}

/// `minimum_statistics`, after the band groups: tracks the minimum over the sub-windows and the
/// window, and updates the noise floor.
fn minimum_statistics_track(len: i16, len_fft: i16, b: &mut MsBuffers<'_>, st: &mut FdCngCom) {
    let lenu = len as usize;
    // Detect sudden offsets based on the FFT bins (core bandwidth)
    if sub(st.ms_fr_cnt, 1) > 0 && sub(st.ms_fr_cnt, MSSUBFRLEN) < 0 {
        // Update the noise floor between buffer updates
        for j in 0..lenu {
            if b.ms_new_min_flag[j] > 0 {
                b.ms_local_min_flag[j] = 1;
            }
            if l_sub(b.ms_current_min_sub_window[j], b.ms_current_min_out[j]) < 0 {
                b.ms_current_min_out[j] = b.ms_current_min_sub_window[j];
            }
        }
        copy_scale_sig_32_16(b.ms_current_min_out, b.ms_noise_floor, len, -16);
    } else if sub(st.ms_fr_cnt, MSSUBFRLEN) >= 0 {
        // Collect buffers and find the minimum over the window
        let at = lenu * st.ms_min_buffer_ptr.max(0) as usize;
        if at + lenu > b.ms_min_buf.len() {
            return;
        }
        b.ms_min_buf[at..at + lenu].copy_from_slice(&b.ms_current_min_sub_window[..lenu]);
        b.ms_current_min_out[..lenu].copy_from_slice(&b.ms_min_buf[..lenu]);
        let mut ptr = lenu;
        for _ in 1..MSNUMSUBFR {
            for j in 0..lenu {
                if l_sub(b.ms_min_buf[ptr], b.ms_current_min_out[j]) < 0 {
                    b.ms_current_min_out[j] = b.ms_min_buf[ptr];
                }
                ptr += 1;
            }
        }
        // Update the local minima
        let mut slope = st.ms_slope[0];
        for j in 0..lenu {
            if j == len_fft as usize {
                slope = st.ms_slope[1];
            }
            if b.ms_local_min_flag[j] != 0
                && b.ms_new_min_flag[j] == 0
                && l_sub(
                    l_shr(b.ms_current_min_sub_window[j], 1),
                    mpy_32_16_1(b.ms_current_min_out[j], slope),
                ) < 0
                && l_sub(b.ms_current_min_sub_window[j], b.ms_current_min_out[j]) > 0
            {
                b.ms_current_min_out[j] = b.ms_current_min_sub_window[j];
                let mut i = j;
                for _ in 0..MSNUMSUBFR {
                    b.ms_min_buf[i] = b.ms_current_min_out[j];
                    i += lenu;
                }
            }
        }
        // Reset
        b.ms_local_min_flag[..lenu].fill(0);
        b.ms_current_min[..lenu].fill(MAX_32);
        // Get the noise floor
        copy_scale_sig_32_16(b.ms_current_min_out, b.ms_noise_floor, len, -16);
    }
}

/// `minimum_statistics`: the reset after a sudden offset in the input energy.
fn minimum_statistics_offset(
    len: i16,
    len_fft: i16,
    cnt: usize,
    b: &mut MsBuffers<'_>,
    st: &mut FdCngCom,
) {
    let lenu = len as usize;
    if l_sub(mpy_32_16_1(st.ms_psd_sum[0], 655), st.ms_periodog_sum[0]) > 0 {
        if st.offsetflag > 0 {
            b.ms_psd[..lenu].copy_from_slice(&b.ms_periodog[..lenu]);
            for j in 0..lenu {
                b.ms_current_min_out[j] = l_deposit_h(b.ms_periodog[j]);
            }
            st.ms_alpha_cor[..cnt.min(2)].fill(MAX_32);
            b.ms_alpha[..lenu].fill(0);
            b.ms_psd_first_moment[..lenu].copy_from_slice(&b.ms_periodog[..lenu]);
            b.ms_psd_second_moment[..lenu].fill(0);
            st.ms_psd_sum[0] = dotp_s(b.ms_periodog, b.psize, len_fft, 4);
            if sub(len_fft, len) < 0 {
                let lf = len_fft as usize;
                st.ms_psd_sum[1] =
                    dotp_s(&b.ms_periodog[lf..], &b.psize[lf..], sub(len, len_fft), 4);
            }
        }
        st.offsetflag = 1;
    } else {
        st.offsetflag = 0;
    }
}
