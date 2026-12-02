//! TS 26.442 `lib_enc/fd_cng_enc.c`: the frequency-domain comfort noise encoder (creation,
//! initialisation, configuration, the reset decision and the noise estimation).

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    ACELP_13K20, ACELP_8K00, AMR_WB_CORE, FB, MSBUFLEN, MSNUMSUBFR, NB, NB_BANDS,
    PREEMPH_COMPENSATION_EXP, SWB, TOTALNOISE_HIST_SIZE, WB,
};
use crate::evs::com::basop_util::{get_scale_factor32, idiv1616_u};
use crate::evs::com::fd_cng_com::{
    bandcombinepow, compress_range, create_fd_cng_com, delete_fd_cng_com, expand_range,
    init_fd_cng_com, init_partitions, minimum_statistics,
};
use crate::evs::com::rom_basop_util::basop_get_tables;
use crate::evs::com::tools::{set16, set32};
use crate::evs::enc::state::{EncoderState, FdCngEnc};
use crate::evs::rom::{
    FDCNGSETUP_NB, FDCNGSETUP_SWB1, FDCNGSETUP_SWB2, FDCNGSETUP_WB1, FDCNGSETUP_WB2,
    FDCNGSETUP_WB3, PREEMPHCOMPENSATION, SIDPARTS_ENCODER_NOISE_EST,
};
use crate::itu::basic_ops::{add, extract_l, l_add, l_shr, shr, sub};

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
}
