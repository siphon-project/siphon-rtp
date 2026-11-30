//! TS 26.442 `lib_enc/fd_cng_enc.c`: the frequency-domain comfort noise encoder (creation,
//! initialisation and configuration).

use crate::evs::cnst::{ACELP_13K20, ACELP_8K00, FB, MSBUFLEN, MSNUMSUBFR, NB, SWB, WB};
use crate::evs::com::basop_util::idiv1616_u;
use crate::evs::com::fd_cng_com::{
    create_fd_cng_com, delete_fd_cng_com, init_fd_cng_com, init_partitions,
};
use crate::evs::com::rom_basop_util::basop_get_tables;
use crate::evs::com::tools::{set16, set32};
use crate::evs::enc::state::FdCngEnc;
use crate::evs::rom::{
    FDCNGSETUP_NB, FDCNGSETUP_SWB1, FDCNGSETUP_SWB2, FDCNGSETUP_WB1, FDCNGSETUP_WB2,
    FDCNGSETUP_WB3, SIDPARTS_ENCODER_NOISE_EST,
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
        let hs = configured(16000, WB, 13200);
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
}
