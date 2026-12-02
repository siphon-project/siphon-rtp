//! TS 26.442 `lib_enc/fd_cng_enc.c`: the frequency-domain comfort noise encoder (creation,
//! initialisation, configuration, the reset decision and the noise estimation).

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::{mpy_32_16_1, mpy_32_32_r};
use crate::evs::cnst::{
    ACELP_13K20, ACELP_8K00, ACELP_CORE, ALDO_WINDOW, AMR_WB_CORE, FB, FRAME_NO_DATA, FULL_OVERLAP,
    IND_ACELP_16KHZ, IND_ENERGY, IND_LSF, IND_SID_TYPE, LD_DATA_SCALE, L_EXC_MEM, L_FRAME16K, M,
    MBEST_MAX, MODE1, MODE2, MSBUFLEN, MSNUMSUBFR, M_MAX, NB, NB_BANDS, NB_LAST_BAND_SCALE,
    NSTAGES_MAX, N_GAIN_MAX, N_GAIN_MIN, N_ZERO_MDCT_NS, PREEMPH_COMPENSATION_EXP, SID_2K40, SWB,
    SWB_13K2_LAST_BAND_SCALE, TCX_IMDCT_HEADROOM, TOTALNOISE_HIST_SIZE, WB, WORD32_BITS,
};
use crate::evs::com::basop_util::{
    basop_util_inv_log2, basop_util_log2, basop_util_norm_s_bands2shift,
    get_norm_reciprocal_word16, get_scale_factor32, idiv1616_u, limit_scale32,
};
use crate::evs::com::bitstream::{push_indice, push_next_indice};
use crate::evs::com::fd_cng_com::{
    apply_scale, bandcombinepow, compress_range, create_fd_cng_com, delete_fd_cng_com,
    expand_range, fd_cng_acelp_overlap, fd_cng_fft_noise, fd_cng_lp_ener_update, init_fd_cng_com,
    init_partitions, lpc_from_spectrum, minimum_statistics, msvq_decoder, scalebands,
    synthesis_stft, StftOverlap, StftSpectrum,
};
use crate::evs::com::lsf_tools::e_lpc_f_lsp_a_conversion;
use crate::evs::com::rom_basop_util::basop_get_tables;
use crate::evs::com::tcx_utils::{
    tcx_windowing_synthesis_current_frame, tcx_windowing_synthesis_past_frame,
};
use crate::evs::com::tools::{set16, set32};
use crate::evs::dec::state::FdCngCom;
use crate::evs::enc::state::{EncoderState, FdCngEnc};
use crate::evs::macros::ns2sa;
use crate::evs::rom::{
    BITS_37BITS, CDK_37BITS, FDCNGSETUP_NB, FDCNGSETUP_SWB1, FDCNGSETUP_SWB2, FDCNGSETUP_WB1,
    FDCNGSETUP_WB2, FDCNGSETUP_WB3, LEVELS_37BITS, MAXC_37BITS, MAXN_37BITS, PREEMPHCOMPENSATION,
    SIDPARTS_ENCODER_NOISE_EST, STAGES_37BITS,
};
use crate::itu::basic_ops::{
    abs_s, add, extract_h, extract_l, l_add, l_deposit_h, l_deposit_l, l_mac, l_mult, l_shl, l_shr,
    l_sub, shl, shr, shr_r, sub,
};

/// `NPART`: the number of partitions of the noise estimator.
const NPART: i16 = 24;

/// `createFdCngEnc`: allocate the (zeroed) encoder instance and its common part. Init time only.
pub fn create_fd_cng_enc(h_fd_cng_enc: &mut Option<Box<FdCngEnc>>) {
    let mut hs = Box::new(FdCngEnc::zeroed());
    create_fd_cng_com(&mut hs.h_fd_cng_com);
    *h_fd_cng_enc = Some(hs);
}

/// `deleteFdCngEnc`: release the encoder instance.
pub fn delete_fd_cng_enc(h_fd_cng_enc: &mut Option<Box<FdCngEnc>>) {
    if let Some(hs_enc) = h_fd_cng_enc.as_deref_mut() {
        delete_fd_cng_com(&mut hs_enc.h_fd_cng_com);
        *h_fd_cng_enc = None;
    }
}

/// `initFdCngEnc`: initialise the instance for an input sampling rate and CLDFB scale.
pub fn init_fd_cng_enc(hs_enc: &mut FdCngEnc, input_fs: i32, scale: i16) {
    let Some(hs_com) = hs_enc.h_fd_cng_com.as_deref_mut() else {
        return;
    };

    // Initialize common
    init_fd_cng_com(hs_com, scale);

    // Configure the Noise Estimator
    hs_com.num_slots = 16;
    hs_com.num_core_bands = 16;
    hs_com.regular_stop_band = idiv1616_u(extract_l(l_shr(input_fs, 5)), 25);
    if sub(hs_com.regular_stop_band, 40) > 0 {
        hs_com.regular_stop_band = 40;
    }

    hs_com.start_band = 2;
    if sub(hs_com.regular_stop_band, 10) == 0 {
        hs_com.stop_ff_tbin = 160;
        hs_com.stop_band = 160;
        hs_com.n_ff_tpart = 17;
    } else {
        hs_com.stop_ff_tbin = 256;
        hs_com.stop_band = add(
            sub(hs_com.regular_stop_band, hs_com.num_core_bands),
            hs_com.stop_ff_tbin,
        );
        hs_com.n_ff_tpart = 20;
    }

    init_partitions(
        Some(&SIDPARTS_ENCODER_NOISE_EST),
        24,
        hs_com.start_band,
        hs_com.stop_band,
        &mut hs_com.part,
        &mut hs_com.npart,
        &mut hs_com.midband,
        &mut hs_com.psize,
        &mut hs_com.psize_norm,
        &mut hs_com.psize_norm_exp,
        &mut hs_com.psize_inv,
        0,
    );

    hs_com.n_cldf_bpart = sub(hs_com.npart, hs_com.n_ff_tpart);
    for j in 0..hs_com.n_cldf_bpart.max(0) as usize {
        let k = j + hs_com.n_ff_tpart as usize;
        hs_com.cldf_bpart[j] = sub(hs_com.part[k], sub(256, hs_com.start_band));
        hs_com.cldf_bpsize_inv[j] = hs_com.psize_inv[k];
    }

    // Initialize noise estimation algorithm
    set32(&mut hs_enc.ms_periodog, 0, NPART);
    hs_enc.ms_periodog_exp_fft = 0;
    hs_enc.ms_periodog_exp_cldfb = 0;
    set32(&mut hs_enc.ms_alpha, 0, NPART);
    set32(&mut hs_enc.ms_bmin_win, 0, NPART);
    set32(&mut hs_enc.ms_bmin_sub_win, 0, NPART);

    set32(&mut hs_enc.ms_noise_est, 0, NPART);
    hs_enc.ms_noise_est_exp = 0;
    set32(&mut hs_enc.energy_ho, 0, NPART);
    set32(&mut hs_enc.ms_noise_est_old, 0, NPART);

    set16(&mut hs_enc.ms_log_periodog, 0, NPART);
    set16(&mut hs_enc.ms_log_noise_est, 0, NPART);
    set16(&mut hs_enc.ms_psd, 0, NPART);
    set16(&mut hs_enc.ms_noise_floor, 0, NPART);
    set32(&mut hs_enc.ms_min_buf, 2_147_483_647, MSNUMSUBFR * NPART); // 1.0 Q31
    set32(&mut hs_enc.ms_current_min, 2_147_483_647, NPART);
    set32(&mut hs_enc.ms_current_min_out, 2_147_483_647, NPART);
    set32(&mut hs_enc.ms_current_min_sub_window, 2_147_483_647, NPART);
    set16(&mut hs_enc.ms_psd_first_moment, 0, NPART);
    set16(&mut hs_enc.ms_periodog_buf, 0, MSBUFLEN * NPART);

    set16(&mut hs_enc.ms_local_min_flag, 0, NPART);
    set16(&mut hs_enc.ms_new_min_flag, 0, NPART);
    hs_enc.ms_periodog_buf_ptr = 0;
    set32(&mut hs_enc.ms_psd_second_moment, 0, NPART);
}

/// `configureFdCngEnc`: select the FFT / CLDFB split for a bandwidth and bit rate, and set up the
/// SID quantizer's partitions.
pub fn configure_fd_cng_enc(hs_enc: &mut FdCngEnc, bandwidth: i16, bitrate: i32) {
    let Some(hs_com) = hs_enc.h_fd_cng_com.as_deref_mut() else {
        return;
    };
    let mut psize_dec = [0i16; NPART as usize];
    let mut psize_dec_norm = [0i16; NPART as usize];
    let mut psize_dec_norm_exp: i16 = 0;
    let mut psize_inv_dec = [0i16; NPART as usize];

    set16(&mut psize_dec, 0, NPART);

    hs_com.cng_bandwidth = bandwidth;
    if sub(hs_com.cng_bandwidth, FB) == 0 {
        hs_com.cng_bandwidth = SWB;
    }
    hs_com.cng_bitrate = bitrate;

    if sub(bandwidth, NB) == 0 {
        // NB configuration
        hs_com.fd_cng_setup = FDCNGSETUP_NB;
    } else if sub(bandwidth, WB) == 0 {
        // WB configuration
        if bitrate <= i32::from(ACELP_8K00) {
            // FFT 6.4kHz, no CLDFB
            hs_com.fd_cng_setup = FDCNGSETUP_WB1;
        } else if bitrate <= i32::from(ACELP_13K20) {
            // FFT 6.4kHz, CLDFB 8.0kHz
            hs_com.fd_cng_setup = FDCNGSETUP_WB2;
        } else {
            // FFT 8.0kHz, no CLDFB
            hs_com.fd_cng_setup = FDCNGSETUP_WB3;
        }
    } else if bitrate <= i32::from(ACELP_13K20) {
        // SWB/FB configuration: FFT 6.4kHz, CLDFB 14kHz
        hs_com.fd_cng_setup = FDCNGSETUP_SWB1;
    } else {
        // FFT 8.0kHz, CLDFB 16kHz
        hs_com.fd_cng_setup = FDCNGSETUP_SWB2;
    }
    hs_com.fftlen = hs_com.fd_cng_setup.fftlen;
    hs_enc.stop_ff_tbin_dec = hs_com.fd_cng_setup.stop_fftbin;

    // Configure the SID quantizer and the Confort Noise Generator
    hs_enc.start_band_dec = hs_com.start_band;
    let sid_partitions = hs_com.fd_cng_setup.sid_partitions;
    let last = usize::try_from(hs_com.fd_cng_setup.num_partitions - 1).unwrap_or(0);
    hs_enc.stop_band_dec = add(sid_partitions.get(last).copied().unwrap_or(0), 1);
    init_partitions(
        Some(sid_partitions),
        hs_com.fd_cng_setup.num_partitions,
        hs_enc.start_band_dec,
        hs_enc.stop_band_dec,
        &mut hs_enc.part_dec,
        &mut hs_enc.npart_dec,
        &mut hs_enc.midband_dec,
        &mut psize_dec,
        &mut psize_dec_norm,
        &mut psize_dec_norm_exp,
        &mut psize_inv_dec,
        0,
    );
    hs_enc.n_ff_tpart_dec = if sub(hs_enc.stop_ff_tbin_dec, 160) == 0 {
        17
    } else if sub(hs_enc.stop_ff_tbin_dec, 256) == 0 {
        20
    } else {
        21
    };

    match hs_com.fftlen {
        512 => {
            hs_com.fftlen_shift = 8;
            hs_com.fftlen_fac = 32767; // 1.0 Q15
        }
        640 => {
            hs_com.fftlen_shift = 9;
            hs_com.fftlen_fac = 20480; // 0.625 Q15
        }
        // "Unsupported FFT length for FD-based CNG": every setup is 512 or 640
        _ => {}
    }
    hs_com.olap_win_ana = basop_get_tables(shr(hs_com.fftlen, 1)).twiddle;
    hs_com.olap_win_syn = basop_get_tables(shr(hs_com.fftlen, 2)).twiddle;
    hs_com.frame_size = shr(hs_com.fftlen, 1);
}

/// `resetFdCngEnc`: detect a fast increase of the total noise estimate (a history of
/// `TOTALNOISE_HIST_SIZE` increases adding up to more than 5.0 after the 150th frame), a bandwidth
/// increase or a switch from AMR-WB IO, and restart the minimum statistics (`fd_cng_reset_flag`,
/// the initialisation counter and the old initial value of the common part). A state without a
/// FD-CNG instance (the reference would dereference NULL) keeps its reset flag only.
pub fn reset_fd_cng_enc(st: &mut EncoderState) {
    let thresh: i16 = 5 * 256; // 5.0 in Q8

    // st->totalNoise_fx: Q8 noise estimator - total noise energy
    // Detect fast increase of totalNoise
    let mut total_noise_increase = sub(st.total_noise, st.last_total_noise);
    st.last_total_noise = st.total_noise;

    if total_noise_increase > 0 {
        if sub(st.total_noise_increase_len, TOTALNOISE_HIST_SIZE) == 0 {
            for n in 0..(TOTALNOISE_HIST_SIZE - 1) as usize {
                st.total_noise_increase_hist[n] = st.total_noise_increase_hist[n + 1];
            }
            st.total_noise_increase_hist[(TOTALNOISE_HIST_SIZE - 1) as usize] =
                total_noise_increase;
        } else {
            st.total_noise_increase_hist[st.total_noise_increase_len as usize] =
                total_noise_increase;
            st.total_noise_increase_len = add(st.total_noise_increase_len, 1);
        }
    } else {
        st.total_noise_increase_len = 0;
    }

    total_noise_increase = 0;
    for n in 0..st.total_noise_increase_len as usize {
        total_noise_increase = add(total_noise_increase, st.total_noise_increase_hist[n]);
    }

    let tmp_test = sub(total_noise_increase, thresh) > 0
        && sub(st.total_noise_increase_len, TOTALNOISE_HIST_SIZE) == 0
        && sub(st.ini_frame, 150) > 0;

    if tmp_test
        || sub(st.input_bwidth, st.last_input_bwidth) > 0
        || sub(st.last_core, AMR_WB_CORE) == 0
    {
        st.fd_cng_reset_flag = 1;
        if let Some(com) = st
            .h_fd_cng_enc
            .as_deref_mut()
            .and_then(|hs| hs.h_fd_cng_com.as_deref_mut())
        {
            com.ms_fr_cnt_init_counter = 0;
            com.init_old = 32767;
        }
    } else if st.fd_cng_reset_flag > 0 && sub(st.fd_cng_reset_flag, 10) < 0 {
        st.fd_cng_reset_flag = add(st.fd_cng_reset_flag, 1);
    } else {
        st.fd_cng_reset_flag = 0;
    }
}

/// `perform_noise_estimation_enc`: noise estimation of the FD-CNG encoder. The band energies
/// `band_energies` (two halves of `NB_BANDS`, exponent `band_energies_exp`) and the CLDFB energies
/// `ener_buffer` (exponent `ener_buffer_exp`) are grouped into the periodogram partitions
/// `ms_periodog` with a common exponent, log-compressed, run through the minimum statistics and
/// expanded to `ms_noise_est`. An instance without its common part (the reference would
/// dereference NULL) is left untouched.
pub fn perform_noise_estimation_enc(
    band_energies: &[i32],
    band_energies_exp: i16,
    ener_buffer: &[i32],
    ener_buffer_exp: i16,
    st: &mut FdCngEnc,
) {
    let Some(com) = st.h_fd_cng_com.as_deref_mut() else {
        return;
    };
    let n_fft_part = com.n_ff_tpart;
    let n_cldfb_part = com.n_cldf_bpart;
    let num_core_bands = com.num_core_bands;
    let regular_stop_band = com.regular_stop_band;
    // the reference asserts numSlots == 16

    // preemphasis compensation and grouping of per bin energies into msPeriodog
    for i in 0..n_fft_part as usize {
        let tmp = l_add(
            l_shr(band_energies[i], 1),
            l_shr(band_energies[i + NB_BANDS as usize], 1),
        );
        st.ms_periodog[i] = mpy_32_16_1(tmp, PREEMPHCOMPENSATION[i]);
    }

    // exponent for fft part of msPeriodog
    st.ms_periodog_exp_fft = add(band_energies_exp, PREEMPH_COMPENSATION_EXP);

    let num_bands = sub(regular_stop_band, num_core_bands);
    if num_bands > 0 {
        // Adjust to the desired time resolution by averaging the periodograms over the CLDFB time
        // slots
        let mut n = 0usize;
        for j in num_core_bands..regular_stop_band {
            com.periodog[n] = mpy_32_16_1(ener_buffer[j as usize], com.scaling_factor);
            n += 1;
        }

        // exponent for cldfb part of msPeriodog
        com.exp_cldfb_periodog = add(
            sub(ener_buffer_exp, 4),
            crate::evs::cnst::CLDFBSCALINGFACTOR_EXP,
        );

        // Adjust CLDFB filterbank to the desired frequency resolution by averaging over spectral
        // partitions for SID transmission
        bandcombinepow(
            &com.periodog,
            com.exp_cldfb_periodog,
            num_bands,
            &com.cldf_bpart,
            com.n_cldf_bpart,
            &com.cldf_bpsize_inv,
            &mut st.ms_periodog[n_fft_part as usize..],
            &mut st.ms_periodog_exp_cldfb,
        );

        // find common exponent for fft part and cldfb part of msperiodog
        let mut s1 = get_scale_factor32(&st.ms_periodog, n_fft_part);
        let mut s2 = get_scale_factor32(&st.ms_periodog[n_fft_part as usize..], n_cldfb_part);
        let s = sub(st.ms_periodog_exp_fft, s1).max(sub(st.ms_periodog_exp_cldfb, s2));
        s1 = sub(s, st.ms_periodog_exp_fft);
        s2 = sub(s, st.ms_periodog_exp_cldfb);
        st.ms_periodog_exp_fft = s;
        st.ms_periodog_exp_cldfb = s;

        for i in 0..n_fft_part as usize {
            st.ms_periodog[i] = l_shr(st.ms_periodog[i], s1);
        }
        for i in 0..n_cldfb_part as usize {
            st.ms_periodog[n_fft_part as usize + i] =
                l_shr(st.ms_periodog[n_fft_part as usize + i], s2.min(31));
        }
    }

    // exponent for entire msPeriodog vector
    st.ms_periodog_exp = st.ms_periodog_exp_fft;

    // Compress MS inputs
    compress_range(
        &st.ms_periodog,
        st.ms_periodog_exp,
        &mut st.ms_log_periodog,
        com.npart,
    );

    // Call the minimum statistics routine for noise estimation (`psize_norm` is only read; the
    // routine's writes to the common part do not touch it)
    let psize_norm = com.psize_norm;
    minimum_statistics(
        com.npart,
        com.n_ff_tpart,
        &psize_norm,
        &st.ms_log_periodog,
        &mut st.ms_noise_floor,
        &mut st.ms_log_noise_est,
        &mut st.ms_alpha,
        &mut st.ms_psd,
        &mut st.ms_psd_first_moment,
        &mut st.ms_psd_second_moment,
        &mut st.ms_min_buf,
        &mut st.ms_bmin_win,
        &mut st.ms_bmin_sub_win,
        &mut st.ms_current_min,
        &mut st.ms_current_min_out,
        &mut st.ms_current_min_sub_window,
        &mut st.ms_local_min_flag,
        &mut st.ms_new_min_flag,
        &mut st.ms_periodog_buf,
        &mut st.ms_periodog_buf_ptr,
        com,
    );

    // Expand MS outputs
    expand_range(
        &st.ms_log_noise_est,
        &mut st.ms_noise_est,
        &mut st.ms_noise_est_exp,
        com.npart,
    );
}

/// `AdjustFirstSID`: at the beginning of each CNG phase (the first hangover frame, `cnt_sid` 1 after
/// an active frame) seed the noise estimator `msNoiseEst` from the periodogram of the hangover
/// frame, smoothed with the estimate of the last CNG phase (`msNoiseEst_old`) by a weight that
/// falls with the number of active frames before it; in every frame count the active frames in a
/// row or, in a SID or no-data frame, store the noise estimate for the next phase.
///
/// The reference passes the arrays and counters of `hFdCngEnc_fx` and its common part
/// (`npart`, `msPeriodog`, `msPeriodog_exp`, `energy_ho`, `energy_ho_exp`, `msNoiseEst`,
/// `msNoiseEst_exp`, `msNoiseEst_old`, `msNoiseEst_old_exp`, `active_frame_counter`) next to the
/// state; here they all come from `st`. A state without the FD-CNG instance (the call is guarded by
/// the instance being present) is left alone.
pub fn adjust_first_sid(st: &mut EncoderState) {
    let first_hangover_frame =
        sub(st.cnt_sid, 1) == 0 && l_sub(st.last_core_brate, i32::from(SID_2K40)) > 0;
    let active_frame = l_sub(st.core_brate, i32::from(SID_2K40)) != 0
        && l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) != 0;
    let Some(enc) = st.h_fd_cng_enc.as_deref_mut() else {
        return;
    };
    let Some(com) = enc.h_fd_cng_com.as_deref_mut() else {
        return;
    };
    let npart = (com.npart.max(0) as usize).min(enc.ms_periodog.len());

    if first_hangover_frame {
        // Detect the hangover period and the first SID frame at the beginning of each CNG phase

        // First hangover frame
        enc.energy_ho[..npart].copy_from_slice(&enc.ms_periodog[..npart]);
        enc.energy_ho_exp = enc.ms_periodog_exp;

        // Set first SID to current input level but add some smoothing
        let (lambda, lambda_m1);
        if sub(com.active_frame_counter, 254) >= 0 {
            lambda = 0;
            lambda_m1 = 0x7FFF;
        } else {
            // -0.94229902485 = 1024.0*log10(0.96)/log10(2.0)/64.0
            // active_frame_counter scaled by (1/1024.0) for compensation
            let mut tmp32 = l_shl(
                l_deposit_l(add(com.active_frame_counter, 1)),
                WORD32_BITS - 1 - 10,
            );
            tmp32 = basop_util_inv_log2(mpy_32_16_1(tmp32, -30877)); // -0.94229902485 Q15
            lambda = extract_h(tmp32);
            lambda_m1 = extract_h(l_sub(0x7FFF_FFFF, tmp32));
        }

        let inv_fac = get_norm_reciprocal_word16(1);

        // one bit headroom for addition
        let mut sc = add(enc.ms_noise_est_old_exp.max(enc.energy_ho_exp), 1);
        let mut s1 = limit_scale32(sub(sc, enc.ms_noise_est_old_exp));
        let mut s2 = limit_scale32(sub(sc, enc.energy_ho_exp));
        enc.energy_ho_exp = sc;

        for i in 0..npart {
            enc.ms_noise_est_old[i] = mpy_32_16_1(enc.ms_noise_est_old[i], lambda);
            let tmp32 = mpy_32_16_1(mpy_32_16_1(enc.energy_ho[i], inv_fac), lambda_m1);
            enc.energy_ho[i] = l_add(l_shr(enc.ms_noise_est_old[i], s1), l_shr(tmp32, s2));
        }

        sc = enc.ms_noise_est_exp.max(enc.energy_ho_exp);
        s1 = limit_scale32(sub(sc, enc.ms_noise_est_exp));
        s2 = limit_scale32(sub(sc, enc.energy_ho_exp));
        enc.ms_noise_est_exp = sc;

        let mut positive = false;
        for i in 0..npart {
            let ms_noise_est_local = l_shr(enc.ms_noise_est[i], s1);
            let energy_ho_local = l_shr(enc.energy_ho[i], s2);
            if l_sub(ms_noise_est_local, energy_ho_local) > 0 {
                enc.ms_noise_est[i] = energy_ho_local;
            } else {
                enc.ms_noise_est[i] = ms_noise_est_local;
            }
            if enc.ms_noise_est[i] > 0 {
                positive = true;
            }
        }
        // Set exponent to zero if msNoiseEst is zero
        if !positive {
            enc.ms_noise_est_exp = 0;
        }

        com.active_frame_counter = 0;
    }
    if active_frame {
        // Count the number of active frames in a row
        com.active_frame_counter = add(com.active_frame_counter, 1);
    } else {
        // Store the noise estimate obtained in the CNG phases
        enc.ms_noise_est_old[..npart].copy_from_slice(&enc.ms_noise_est[..npart]);
        enc.ms_noise_est_old_exp = enc.ms_noise_est_exp;
    }
}

/// `msvq_encoder`: multi-stage vector quantisation of `u[..n]` (Q9.7) with a tree search of
/// `max_c` candidates per stage over `stages` stages of `levels[s]` vectors of `cb[s]` (vectors
/// `max_n` apart); the winning path's indices go to `idx[..stages]`.
// indices mirror the reference's pointer walks
#[allow(clippy::needless_range_loop, clippy::too_many_lines)]
fn msvq_encoder(
    cb: &[&[i16]],
    u: &[i16],
    levels: &[i16],
    max_c: i16,
    stages: i16,
    n: i16,
    max_n: i16,
    idx: &mut [i16],
) {
    const MAX_C: usize = MBEST_MAX as usize;
    const MAX_STAGES: usize = NSTAGES_MAX as usize;
    const MAX_N: usize = M_MAX as usize;
    let (max_c, stages, n, max_n) = (
        (max_c.max(0) as usize).min(MAX_C),
        (stages.max(0) as usize).min(MAX_STAGES),
        (n.max(0) as usize).min(MAX_N),
        max_n.max(0) as usize,
    );

    // Allocate memory for previous (parent) and current nodes. Parent node is indexed [0], current
    // node is indexed [1]; the reference swaps pointers, here `current` names the slot of [1].
    let mut indices = [[0i16; MAX_C * MAX_STAGES]; 2];
    let mut resid = [[0i16; MAX_C * MAX_N]; 2];
    let mut dist = [[0i32; MAX_C]; 2];
    let mut parents = [0usize; MAX_C];
    let mut current = 1usize;

    // ISF weights are normalized, so it is always better to multiply it first
    // Set up inital distance vector
    let mut ss2 = l_mult(u[0], u[0]);
    for j in 1..n {
        ss2 = l_mac(ss2, u[j], u[j]);
    }
    for j in 0..max_c {
        dist[current][j] = ss2;
    }

    // Set up inital error (residual) vectors
    for c in 0..max_c {
        resid[current][c * n..(c + 1) * n].copy_from_slice(&u[..n]);
    }

    // Loop over all stages
    let mut m = 1usize;
    for s in 0..stages {
        let cb_stage = cb[s];

        // Set up pointers to parent and current nodes
        current ^= 1;
        let parent = current ^ 1;

        // p_max points to maximum distortion node (worst of best)
        let mut p_max = 0usize;

        // Set distortions to a large value
        for j in 0..max_c {
            dist[current][j] = i32::MAX;
        }

        for j in 0..levels[s].max(0) as usize {
            // Compute weighted codebook element and its energy
            let vector = &cb_stage[j * max_n..j * max_n + n];
            let mut en = l_mult(vector[0], vector[0]);
            for i in 1..n {
                en = l_mac(en, vector[i], vector[i]);
            }

            // Iterate over all parent nodes
            for c in 0..m {
                let residual = &resid[parent][c * n..(c + 1) * n];
                let mut t1 = l_mult(residual[0], vector[0]);
                for i in 1..n {
                    t1 = l_mac(t1, residual[i], vector[i]);
                }

                let tmp = l_add(dist[parent][c], l_sub(en, l_shl(t1, 1)));

                t1 = l_sub(tmp, dist[current][p_max]);
                if t1 <= 0 {
                    // Replace worst
                    dist[current][p_max] = tmp;
                    indices[current][p_max * stages + s] = j as i16;
                    parents[p_max] = c;

                    p_max = 0;
                    for i in 1..max_c {
                        if l_sub(dist[current][i], dist[current][p_max]) > 0 {
                            p_max = i;
                        }
                    }
                }
            }
        }

        // Compute error vectors for each node
        for c in 0..max_c {
            // Subtract codebook entry from residual vector of parent node
            let p1 = parents[c] * n;
            let p2 = usize::try_from(indices[current][c * stages + s]).unwrap_or(0) * max_n;
            for j in 0..n {
                resid[current][c * n + j] = sub(resid[parent][p1 + j], cb_stage[p2 + j]);
            }

            // Get indices that were used for parent node
            for k in 0..s {
                indices[current][c * stages + k] = indices[parent][parents[c] * stages + k];
            }
        }
        m = max_c;
    }

    // Find the optimum candidate (search for minimum)
    let mut c2 = 0usize;
    for i in 1..max_c {
        if l_sub(dist[current][i], dist[current][c2]) < 0 {
            c2 = i;
        }
    }

    idx[..stages].copy_from_slice(&indices[current][c2 * stages..(c2 + 1) * stages]);
}

/// `FdCng_encodeSID`: quantise the noise estimate of a SID frame: the log levels of the
/// `npartDec` partitions (a gain-normalised vector by a 6-stage MSVQ, 37 bits) and the global gain
/// (7 bits), write them to the bitstream, and set up the CNG noise levels and filter
/// (`cngNoiseLevel`, `A_cng`) from the quantised values, as the decoder will.
/// The reference's `stenc` is `st.h_fd_cng_enc` and `corest` the state itself. A state without the
/// FD-CNG instance (the reference would dereference NULL) is left alone.
pub fn fd_cng_encode_sid(st: &mut EncoderState, preemph_fac: i16) {
    let Some(mut stenc) = st.h_fd_cng_enc.take() else {
        return;
    };
    if let Some(mut com) = stenc.h_fd_cng_com.take() {
        fd_cng_encode_sid_on(&stenc, &mut com, st, preemph_fac);
        stenc.h_fd_cng_com = Some(com);
    }
    st.h_fd_cng_enc = Some(stenc);
}

/// [`fd_cng_encode_sid`] on the instance and its common part moved out of `corest`.
// indices mirror the reference's pointer walks
#[allow(clippy::needless_range_loop)]
fn fd_cng_encode_sid_on(
    stenc: &FdCngEnc,
    st: &mut FdCngCom,
    corest: &mut EncoderState,
    preemph_fac: i16,
) {
    let mut v = [0i32; 32];
    let mut indices = [0i16; 32];
    let mut v16 = [0i16; 32];

    // Init
    let e_exp = stenc.ms_noise_est_exp;
    let e_exp_ld64 = l_shl(i32::from(e_exp), WORD32_BITS - 1 - LD_DATA_SCALE);
    let energy = &stenc.ms_noise_est;

    let n = stenc.npart_dec;
    let n_us = (n.max(0) as usize).min(v.len());

    let norm_fac_n = get_norm_reciprocal_word16(n);
    let norm_shift_n = basop_util_norm_s_bands2shift(n);

    let norm_fac_gain = get_norm_reciprocal_word16(N_GAIN_MAX - N_GAIN_MIN);
    let norm_shift_gain = basop_util_norm_s_bands2shift(N_GAIN_MAX - N_GAIN_MIN);

    // Convert to LOG

    // e: Q14.23 format, v: Q9.23 format
    let mut e = l_deposit_l(0);
    let tmp = mpy_32_32_r(l_shl(1, sub(31, e_exp)), 214_748); // 1e-4f, Q31-E_Exp
    for i in 0..n_us {
        // assert( E[i] != 0 );
        // constant: 0.75257498916 = 10.0 * log10(2.0)/log10(10.0) * 0.25
        v[i] = mpy_32_16_1(
            l_add(basop_util_log2(l_add(energy[i], tmp.max(1))), e_exp_ld64),
            24660, // 0.75257498916 Q15
        );
        e = l_add(e, l_shr(v[i], norm_shift_n));
    }
    e = l_shl(mpy_32_16_1(e, shl(norm_fac_n, sub(norm_shift_n, 1))), 1);

    // Normalize MSVQ input

    // gain: Q9.23 format
    let mut gain = l_deposit_l(0);
    for i in N_GAIN_MIN as usize..N_GAIN_MAX as usize {
        gain = l_add(gain, l_shr(v[i], norm_shift_gain));
    }
    gain = l_shl(
        mpy_32_16_1(gain, shl(norm_fac_gain, sub(norm_shift_gain, 1))),
        1,
    );

    for i in 0..n_us {
        v16[i] = extract_h(l_sub(v[i], gain));
    }

    // MSVQ encoder
    msvq_encoder(
        &CDK_37BITS,
        &v16,
        &LEVELS_37BITS,
        MAXC_37BITS,
        STAGES_37BITS,
        n,
        MAXN_37BITS,
        &mut indices,
    );

    // MSVQ decoder
    msvq_decoder(
        &CDK_37BITS,
        STAGES_37BITS,
        n,
        MAXN_37BITS,
        &indices,
        &mut v16,
    );

    for i in 0..n_us {
        v[i] = l_deposit_h(v16[i]);
    }

    // Compute gain, Q9.23 format
    gain = 0;
    for i in 0..n_us {
        gain = l_add(gain, l_shr(v[i], norm_shift_n));
    }
    gain = l_sub(
        e,
        l_shl(mpy_32_16_1(gain, shl(norm_fac_n, sub(norm_shift_n, 1))), 1),
    );

    // Apply bitrate-dependant scale
    apply_scale(&mut gain, st.cng_bandwidth, st.cng_bitrate);

    // Quantize gain, Q14.23 format
    gain = l_add(gain, l_shr(gain, 1));
    gain = l_add(gain, 507_510_784); // 60.5 Q23
    let mut index = extract_l(l_shr(gain, WORD32_BITS - 1 - 8));
    if index < 0 {
        index = 0;
    }
    if sub(index, 127) > 0 {
        index = 127;
    }

    // gain Q14.23 format
    gain = l_shl(l_deposit_l(index), WORD32_BITS - 1 - 8);
    gain = l_sub(gain, 503_316_480); // 60.0 Q23
    gain = mpy_32_16_1(gain, 21845); // 2.0f/3.0f Q15

    // Apply gain and undo log

    // sidNoiseEst: format Q6.26, 0.66438561897 = log10(10)/log10(2.0) / 10.0 * 2.0

    // calculate worst case for scaling
    let mut max_val = i32::MIN; // -1.0 Q31
    for i in 0..n_us {
        max_val = max_val.max(v[i]);
    }

    max_val = l_add(max_val, gain);
    max_val = l_shl(mpy_32_16_1(max_val, 21771), 1); // 0.66438561897 Q15

    let mut sid_noise_est_exp: i16 = 0;
    while max_val >= 0 {
        max_val = l_sub(max_val, 33_554_432); // 0.015625 Q31
        sid_noise_est_exp = add(sid_noise_est_exp, 1);
    }
    st.sid_noise_est_exp = sid_noise_est_exp;
    let e_exp_ld64 = l_shl(
        i32::from(sid_noise_est_exp),
        WORD32_BITS - 1 - LD_DATA_SCALE,
    );

    for i in 0..n_us {
        let mut tmp = l_add(v[i], gain);
        tmp = l_shl(mpy_32_16_1(tmp, 21771), 1); // 0.66438561897 Q15
        tmp = l_sub(tmp, e_exp_ld64);
        // assert(tmp < 0);
        st.sid_noise_est[i] = basop_util_inv_log2(tmp);
    }

    // NB last band energy compensation
    if n_us > 0 && sub(st.cng_bandwidth, NB) == 0 {
        st.sid_noise_est[n_us - 1] = mpy_32_16_1(st.sid_noise_est[n_us - 1], NB_LAST_BAND_SCALE);
    }

    if n_us > 0
        && sub(st.cng_bandwidth, SWB) == 0
        && l_sub(st.cng_bitrate, i32::from(ACELP_13K20)) <= 0
    {
        st.sid_noise_est[n_us - 1] =
            mpy_32_16_1(st.sid_noise_est[n_us - 1], SWB_13K2_LAST_BAND_SCALE);
    }

    // Write bitstream
    if sub(corest.codec_mode, MODE2) == 0 {
        for i in 0..STAGES_37BITS as usize {
            push_next_indice(corest, indices[i] as u16, BITS_37BITS[i]);
        }
        push_next_indice(corest, index as u16, 7);
    } else {
        push_indice(corest, IND_SID_TYPE, 1, 1);
        push_indice(corest, IND_ACELP_16KHZ, corest.bwidth as u16, 2);
        if sub(corest.l_frame, L_FRAME16K) == 0 {
            push_indice(corest, IND_ACELP_16KHZ, 1, 1);
        } else {
            push_indice(corest, IND_ACELP_16KHZ, 0, 1);
        }
        for i in 0..STAGES_37BITS as usize {
            push_indice(corest, IND_LSF, indices[i] as u16, BITS_37BITS[i]);
        }
        push_indice(corest, IND_ENERGY, index as u16, 7);
    }

    // Interpolate the bin/band-wise levels from the partition levels
    // sidNoiseEst: Q6.26 format => cngNoiseLevel: Q6.26 format
    scalebands(
        &st.sid_noise_est,
        &stenc.part_dec,
        stenc.npart_dec,
        &stenc.midband_dec,
        stenc.n_ff_tpart_dec,
        sub(stenc.stop_band_dec, stenc.start_band_dec),
        &mut st.cng_noise_level,
        1,
    );
    st.cng_noise_level_exp = st.sid_noise_est_exp;

    lpc_from_spectrum(
        &st.cng_noise_level,
        st.cng_noise_level_exp,
        stenc.start_band_dec,
        stenc.stop_ff_tbin_dec,
        st.fftlen,
        &mut st.a_cng,
        M,
        preemph_fac,
    );
}

/// `generate_comfort_noise_enc`: one frame of comfort noise: Gaussian noise shaped by
/// `cngNoiseLevel` in the FFT bins, STFT synthesis into `timeDomainBuffer` (with the CNG
/// excitation for LP-CNG when `gen_exc` is set), the update of the LP-CNG excitation energy
/// `lp_ener`, and in MODE2 the overlap-add with the last active frame (TCX or ACELP). The FD-CNG
/// state is `stcod.h_fd_cng_enc`; `q_new` is the scaling of the excitation.
pub fn generate_comfort_noise_enc(stcod: &mut EncoderState, q_new: i16, gen_exc: i16) {
    let Some(mut stenc) = stcod.h_fd_cng_enc.take() else {
        return;
    };
    if let Some(mut com) = stenc.h_fd_cng_com.take() {
        generate_comfort_noise_enc_on(&stenc, &mut com, stcod, q_new, gen_exc);
        stenc.h_fd_cng_com = Some(com);
    }
    stcod.h_fd_cng_enc = Some(stenc);
}

/// [`generate_comfort_noise_enc`] on the instance and its common part moved out of `stcod`.
fn generate_comfort_noise_enc_on(
    stenc: &FdCngEnc,
    st: &mut FdCngCom,
    stcod: &mut EncoderState,
    mut q_new: i16,
    gen_exc: i16,
) {
    let fl = (st.fftlen.max(0) as usize).min(st.fft_buffer.len());

    let noise = fd_cng_fft_noise(st, stenc.start_band_dec, stenc.stop_ff_tbin_dec);

    // If previous frame is active, reset the overlap-add buffer
    let mut tcx_transition: i16 = 0;
    if l_sub(stcod.last_core_brate, i32::from(SID_2K40)) > 0 {
        st.olap_buffer_synth[..fl].fill(0);
        if (sub(stcod.last_core, ACELP_CORE) > 0 && sub(stcod.codec_mode, MODE2) == 0)
            || sub(stcod.codec_mode, MODE1) == 0
        {
            tcx_transition = 1;
        }
    }

    // Perform STFT synthesis (into timeDomainBuffer, through a copy: the synthesis reads the
    // state the buffer lives in)
    let mut time_domain_output = st.time_domain_buffer;
    let olap_win_syn = st.olap_win_syn;
    synthesis_stft(
        StftSpectrum::Common,
        noise.fft_buffer_exp,
        &mut time_domain_output,
        StftOverlap::Common,
        olap_win_syn,
        tcx_transition,
        st,
        gen_exc,
        &mut q_new,
    );
    st.time_domain_buffer = time_domain_output;

    // update CNG excitation energy for LP_CNG
    fd_cng_lp_ener_update(
        &st.exc_cng,
        stcod.l_frame,
        q_new,
        stcod.bwidth,
        stcod.cng_mode,
        &mut stcod.lp_ener,
        &mut stcod.stl,
    );

    // Overlap-add when previous frame is active
    if l_sub(stcod.last_core_brate, i32::from(SID_2K40)) > 0 && sub(stcod.codec_mode, MODE2) == 0 {
        if sub(stcod.last_core, ACELP_CORE) > 0 {
            generate_comfort_noise_enc_tcx_ola(st, stcod);
        } else {
            generate_comfort_noise_enc_acelp_ola(st, stcod, q_new);
        }
    }
}

/// MODE2 transition from an active TCX frame: the TCX overlap windows over `timeDomainBuffer` and
/// the past frame's overlap added.
fn generate_comfort_noise_enc_tcx_ola(st: &mut FdCngCom, stcod: &mut EncoderState) {
    let n = st.frame_size;
    let n2 = shr(st.frame_size, 1);
    let cfg = &stcod.tcx_cfg;
    let mut left_overlap_mode = cfg.tcx_last_overlap_mode;
    if sub(left_overlap_mode, ALDO_WINDOW) == 0 {
        left_overlap_mode = FULL_OVERLAP;
    }

    tcx_windowing_synthesis_current_frame(
        &mut st.time_domain_buffer,
        cfg.tcx_mdct_window, // Keep sine windows for limiting Time modulation
        cfg.tcx_mdct_window_half,
        cfg.tcx_mdct_window_minimum,
        cfg.tcx_mdct_window_length,
        cfg.tcx_mdct_window_half_length,
        cfg.tcx_mdct_window_min_length,
        0,
        left_overlap_mode,
        None,
        &[],
        n / 2,
        // equivalent to: tcx_offset<0?-tcx_offset:0
        shr(sub(abs_s(cfg.tcx_offset), cfg.tcx_offset), 1),
        1,
        0,
        0,
    );

    if cfg.last_aldo != 0 {
        let zero = ns2sa(stcod.sr_core, N_ZERO_MDCT_NS).max(0) as usize;
        for i in 0..n.max(0) as usize {
            st.time_domain_buffer[i] = add(
                st.time_domain_buffer[i],
                shr_r(stcod.old_out[i + zero], stcod.q_old_out),
            );
        }
    } else {
        tcx_windowing_synthesis_past_frame(
            &mut stcod.lp_dmem.txnq,
            &cfg.tcx_aldo_window_1_trunc,
            cfg.tcx_mdct_window_half,
            cfg.tcx_mdct_window_minimum,
            cfg.tcx_mdct_window_length,
            cfg.tcx_mdct_window_half_length,
            cfg.tcx_mdct_window_min_length,
            cfg.tcx_last_overlap_mode,
        );

        for i in 0..n2.max(0) as usize {
            st.time_domain_buffer[i] = add(
                st.time_domain_buffer[i],
                shl(stcod.lp_dmem.txnq[i], TCX_IMDCT_HEADROOM),
            );
        }
    }
}

/// MODE2 transition from an active ACELP frame ([`fd_cng_acelp_overlap`] on the encoder's last LP
/// filter, excitation and synthesis memories). The scaling of the LPCs is Q12, of the
/// deemphasized signals Q0, of the excitation `q_new` and of the preemphasized signals `q_new - 1`.
fn generate_comfort_noise_enc_acelp_ola(st: &mut FdCngCom, stcod: &EncoderState, q_new: i16) {
    let mut old_aq = [0i16; M as usize + 1];
    e_lpc_f_lsp_a_conversion(&stcod.lsp_old, &mut old_aq, M);
    let old_exc_at = sub(L_EXC_MEM, shr(st.frame_size, 1)).max(0) as usize;
    fd_cng_acelp_overlap(
        st,
        &old_aq,
        &stcod.lp_dmem.old_exc[old_exc_at..],
        &stcod.lp_dmem.mem_syn2,
        stcod.lp_dmem.syn[M as usize],
        stcod.preemph_fac,
        q_new,
        sub(q_new, 1),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured(input_fs: i32, bandwidth: i16, bitrate: i32) -> Box<FdCngEnc> {
        let mut h = None;
        create_fd_cng_enc(&mut h);
        let mut hs = h.expect("created");
        init_fd_cng_enc(&mut hs, input_fs, 5);
        configure_fd_cng_enc(&mut hs, bandwidth, bitrate);
        hs
    }

    #[test]
    fn a_16_khz_input_stops_the_regular_bands_at_20_and_the_fft_at_256() {
        let hs = configured(16000, WB, 16400);
        let com = hs.h_fd_cng_com.as_deref().expect("common part");
        assert_eq!(com.regular_stop_band, 20);
        assert_eq!((com.stop_ff_tbin, com.n_ff_tpart), (256, 20));
        assert_eq!(com.fftlen, 640);
        assert_eq!(com.frame_size, 320);
        assert_eq!(com.fftlen_fac, 20480);
        assert!(!com.olap_win_ana.is_empty());
    }

    #[test]
    fn the_bandwidth_and_rate_pick_the_setup() {
        let wb_low = configured(16000, WB, 8000);
        let swb = configured(32000, SWB, 24400);
        let fb = configured(48000, FB, 24400);
        assert_eq!(wb_low.h_fd_cng_com.as_deref().expect("com").fftlen, 512);
        assert_eq!(swb.h_fd_cng_com.as_deref().expect("com").fftlen, 640);
        assert_eq!(fb.h_fd_cng_com.as_deref().expect("com").cng_bandwidth, SWB);
    }

    #[test]
    fn delete_releases_the_instance() {
        let mut h = None;
        create_fd_cng_enc(&mut h);
        assert!(h.as_deref().is_some_and(|hs| hs.h_fd_cng_com.is_some()));
        delete_fd_cng_enc(&mut h);
        assert!(h.is_none());
    }

    #[test]
    fn a_bandwidth_increase_restarts_the_minimum_statistics() {
        let mut st = Box::new(EncoderState::zeroed());
        let mut h = None;
        create_fd_cng_enc(&mut h);
        let mut hs = h.expect("created");
        hs.h_fd_cng_com.as_deref_mut().expect("com").init_old = 5;
        st.h_fd_cng_enc = Some(hs);
        st.input_bwidth = WB;
        st.last_input_bwidth = NB;
        reset_fd_cng_enc(&mut st);
        assert_eq!(st.fd_cng_reset_flag, 1);
        let com = st
            .h_fd_cng_enc
            .as_deref()
            .and_then(|hs| hs.h_fd_cng_com.as_deref());
        assert_eq!(
            com.map(|c| (c.ms_fr_cnt_init_counter, c.init_old)),
            Some((0, 32767))
        );
        // the flag counts up to 10 and then falls back to 0
        st.last_input_bwidth = WB;
        for expected in 2..=10 {
            reset_fd_cng_enc(&mut st);
            assert_eq!(st.fd_cng_reset_flag, expected);
        }
        reset_fd_cng_enc(&mut st);
        assert_eq!(st.fd_cng_reset_flag, 0);
    }

    #[test]
    fn a_fast_total_noise_increase_over_the_whole_history_resets() {
        let mut st = Box::new(EncoderState::zeroed());
        st.ini_frame = 200;
        for step in 1..=5 {
            st.total_noise = 400 * step; // 1.5 in Q8 more every frame
            reset_fd_cng_enc(&mut st);
        }
        // four increases of 400 (> 5.0 in Q8 together) fill the history
        assert_eq!(st.total_noise_increase_len, 4);
        assert_eq!(st.fd_cng_reset_flag, 1);
    }

    #[test]
    fn the_noise_estimation_without_a_common_part_changes_nothing() {
        let mut hs = FdCngEnc::zeroed();
        perform_noise_estimation_enc(&[0; 40], 0, &[0; 60], 0, &mut hs);
        assert_eq!(hs.ms_periodog, [0; 24]);
    }

    /// A state with an FD-CNG instance whose estimator holds `noise` and `energy`.
    fn adjusting(partitions: i16) -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        let mut enc = Box::new(FdCngEnc::zeroed());
        let mut com = Box::new(FdCngCom::zeroed());
        com.npart = partitions;
        enc.h_fd_cng_com = Some(com);
        st.h_fd_cng_enc = Some(enc);
        st
    }

    fn instance(st: &EncoderState) -> &FdCngEnc {
        st.h_fd_cng_enc.as_deref().expect("instance")
    }

    fn common(st: &EncoderState) -> &FdCngCom {
        instance(st).h_fd_cng_com.as_deref().expect("common part")
    }

    #[test]
    fn active_frames_are_counted_in_a_row() {
        let mut st = adjusting(3);
        st.core_brate = 24400;
        adjust_first_sid(&mut st);
        adjust_first_sid(&mut st);
        assert_eq!(common(&st).active_frame_counter, 2);
    }

    #[test]
    fn a_cng_frame_stores_the_noise_estimate_of_the_phase() {
        let mut st = adjusting(3);
        st.core_brate = i32::from(SID_2K40);
        let enc = st.h_fd_cng_enc.as_deref_mut().expect("instance");
        enc.ms_noise_est[..3].copy_from_slice(&[5, 6, 7]);
        enc.ms_noise_est_exp = 4;
        adjust_first_sid(&mut st);
        assert_eq!(&instance(&st).ms_noise_est_old[..3], &[5, 6, 7]);
        assert_eq!(instance(&st).ms_noise_est_old_exp, 4);
        assert_eq!(common(&st).active_frame_counter, 0);
    }

    #[test]
    fn the_first_hangover_frame_of_a_phase_seeds_the_estimate_from_the_periodogram() {
        let mut st = adjusting(2);
        st.cnt_sid = 1;
        st.last_core_brate = 24400;
        st.core_brate = 24400;
        let enc = st.h_fd_cng_enc.as_deref_mut().expect("instance");
        enc.ms_periodog[..2].copy_from_slice(&[1 << 20, 1 << 22]);
        enc.ms_periodog_exp = 10;
        enc.ms_noise_est[..2].copy_from_slice(&[1 << 30, 1 << 30]);
        enc.ms_noise_est_exp = 10;
        enc.ms_noise_est_old_exp = 10;
        // 300 active frames before the phase: the old estimate has no weight
        st.h_fd_cng_enc
            .as_deref_mut()
            .and_then(|enc| enc.h_fd_cng_com.as_deref_mut())
            .expect("common part")
            .active_frame_counter = 300;
        adjust_first_sid(&mut st);
        let enc = instance(&st);
        // the periodogram (times the unit reciprocal) is the energy of the hangover frame, at the
        // exponent one above the larger of the two
        assert_eq!(enc.energy_ho_exp, 11);
        // (halved by the exponent step, within the rounding of the Q15 weights)
        for (value, expected) in [(enc.energy_ho[0], 1 << 19), (enc.energy_ho[1], 1 << 21)] {
            assert!(
                (value - expected).abs() < expected / 100,
                "{value} vs {expected}"
            );
        }
        // the estimate follows the periodogram down but never rises above it
        assert_eq!(enc.ms_noise_est[0], enc.energy_ho[0]);
        assert_eq!(enc.ms_noise_est[1], enc.energy_ho[1]);
        // the frame is active (the rate is not a SID rate), so the counter restarts at one
        assert_eq!(common(&st).active_frame_counter, 1);
    }

    #[test]
    fn the_estimate_exponent_is_cleared_when_every_level_is_zero() {
        let mut st = adjusting(2);
        st.cnt_sid = 1;
        st.last_core_brate = 24400;
        st.core_brate = 24400;
        let enc = st.h_fd_cng_enc.as_deref_mut().expect("instance");
        enc.ms_noise_est_exp = 9;
        adjust_first_sid(&mut st);
        assert_eq!(instance(&st).ms_noise_est_exp, 0);
    }

    #[test]
    fn a_state_without_the_instance_is_left_alone() {
        let mut st = Box::new(EncoderState::zeroed());
        st.cnt_sid = 1;
        adjust_first_sid(&mut st);
        fd_cng_encode_sid(&mut st, 22282);
        generate_comfort_noise_enc(&mut st, 0, 1);
        assert!(st.h_fd_cng_enc.is_none());
        assert_eq!(st.nb_bits_tot, 0);
    }

    #[test]
    fn the_msvq_finds_the_stage_vectors_that_sum_to_the_input() {
        // two stages of four 2-dimensional vectors, 4 apart in the codebook
        let stage1: [i16; 8] = [0, 0, 100, 0, 0, 100, 100, 100];
        let stage2: [i16; 8] = [0, 0, 10, 0, 0, 10, -10, -10];
        let codebook: [&[i16]; 2] = [&stage1, &stage2];
        let mut indices = [0i16; 2];
        // 100,100 plus -10,-10
        msvq_encoder(&codebook, &[90, 90], &[4, 4], 2, 2, 2, 2, &mut indices);
        assert_eq!(indices, [3, 3]);
        // 0,100 plus 10,0 (the second stage corrects the first's residual)
        msvq_encoder(&codebook, &[10, 100], &[4, 4], 2, 2, 2, 2, &mut indices);
        assert_eq!(indices, [2, 1]);
    }

    #[test]
    fn a_tree_search_of_one_candidate_takes_the_best_first_stage_greedily() {
        // the first stage's nearest vector (30,0) leaves a residual no second stage vector fixes
        // better than the path through (50,0), which the two-candidate search keeps
        let stage1: [i16; 4] = [30, 0, 50, 0];
        let stage2: [i16; 4] = [0, 0, -20, 0];
        let codebook: [&[i16]; 2] = [&stage1, &stage2];
        let mut greedy = [0i16; 2];
        let mut wide = [0i16; 2];
        msvq_encoder(&codebook, &[30, 0], &[2, 2], 1, 2, 2, 2, &mut greedy);
        msvq_encoder(&codebook, &[30, 0], &[2, 2], 2, 2, 2, 2, &mut wide);
        // 30,0 is exact with the first vector and the zero correction
        assert_eq!(greedy, [0, 0]);
        assert_eq!(wide, [0, 0]);
        // 30,0 is also 50,0 + -20,0: a tie, the first path found wins
        msvq_encoder(&codebook, &[30, 0], &[2, 2], 2, 2, 2, 2, &mut wide);
        assert_eq!(wide, [0, 0]);
    }
}
