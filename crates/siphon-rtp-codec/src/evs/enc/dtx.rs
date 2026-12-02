//! TS 26.442 `lib_enc/dtx_fx.c`: discontinuous transmission (SID / no-data frame selection, the
//! SID update interval and the long-term speech and noise energies behind it).

use crate::evs::basop::{mpy_32_16_1, mult_32_16};
use crate::evs::cnst::{
    ACELP_13K20, ACELP_16K40, ACELP_24K40, ACELP_7K20, ACELP_9K60, ACELP_CORE, AMR_WB_CORE,
    BUF_L_NRG_FX, DTX_HIST_SIZE, FD_CNG, FIXED_SID_RATE, FRAME_NO_DATA, FRAME_SIZE_NB,
    HO_HIST_SIZE, INT_FS_16K, INT_FS_FX, LP_CNG, L_FRAME, M, MODE1, MODE2, NB,
    ONE_OVER_BUF_H_NRG_FX, SID_1K75, SID_2K40, VOICED_CLAS, WB,
};
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::lsf_tools::lsp2lsf;
use crate::evs::enc::enc_gen_voic_rf::reset_rf_indices;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{FRAMESIZECONFIG, W_DTX_HO_FX};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_add, l_deposit_l, l_mac, l_shl, l_shr, l_sub,
    mult_r, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::l_comp;
use crate::itu::stl2009::{l_mac0, l_mult0, mpy_32_16_ss};

/// Fast adaptation (noise down, speech up).
const ALPHA_ENER_FAST_FX: i16 = 29491;
/// Slow adaptation.
const ALPHA_ENER_SLOW_FX: i16 = 32440;
/// Minimum frame number before SID interval adaptation.
const MIN_CNT: i16 = 50;
/// Estimated SNR (Q8) and the corresponding SID interval: 51 dB corresponds to 25 dB SNR before
/// the noise suppressor.
const SNR_H_FX: i16 = 13056;
const SNR_L_FX: i16 = 9216;
const INT_H: i16 = 50;
const INT_L: i16 = 8;
/// Q8, -4.0.
const LTE_VAR_FX: i16 = -1024;
/// Hangover for switching between CNG types.
const CNG_TYPE_HO: i16 = 20;

/// The reference's `INT_L*65536L-SNR_L_FX/256*65536L*RATIO` with the unparenthesised
/// `RATIO = (INT_H - INT_L)/((SNR_H_FX - SNR_L_FX)/256)` pasted in: `-6081740`.
const SID_INTERVAL_OFFSET: i32 = -6_081_740;
/// The reference's `(32768/256)*RATIO` with the same pasting: `358`.
const SID_INTERVAL_SLOPE: i16 = 358;

/// `dtx_fx`: select SID or no-data frames while the voice activity detector says inactive, track
/// the long-term energies and the SID counters, and limit the encoded bandwidth of a SID frame.
/// `speech` is the frame in `Q_speech` (`L_FRAME` samples are read), `vad` the VAD flag.
pub fn dtx(st: &mut EncoderState, vad: i16, speech: &[i16], q_speech: i16) {
    // Initialization
    if st.ini_frame == 0 {
        st.active_fr_cnt = CNG_TYPE_HO;

        st.cng_type = FD_CNG;
        if sub(st.codec_mode, MODE1) == 0 || st.opt_amr_wb != 0 {
            st.cng_type = LP_CNG;
        }
    }
    if st.opt_dtx_on != 0
        && vad == 0
        && sub(st.ini_frame, 2) > 0 // CNG coding starts after 2 frames
        && st.fd_cng_reset_flag == 0
        && sub(st.last_core, AMR_WB_CORE) != 0
        && st.opt_amr_wb == 0
    {
        dtx_restore_rate_after_active(st);
    }

    // Select SID or FRAME_NO_DATA frame if DTX is enabled
    if st.opt_dtx_on != 0
        && vad == 0
        && sub(st.ini_frame, 2) > 0 // CNG coding starts after 2 frames
        && (l_sub(st.total_brate, i32::from(ACELP_24K40)) <= 0 || sub(st.lp_noise, 1280) < 0)
        && st.fd_cng_reset_flag == 0
    {
        dtx_select_sid_or_no_data(st);
    }

    // Reset counters when in active frame (not in SID or FRAME_NO_DATA frame). The core bit rate
    // can be "-1" at startup, so one can not use core_brate <= 2400.
    if l_sub(st.core_brate, i32::from(SID_2K40)) != 0
        && l_sub(st.core_brate, i32::from(SID_1K75)) != 0
        && st.core_brate != 0
    {
        dtx_active_frame(st);
    }

    // Update speech and background noise long-term energy
    st.frame_ener = l_deposit_l(0);

    if st.opt_dtx_on != 0 {
        dtx_update_long_term_energy(st, speech, q_speech);
    }

    // Update of the SID counter
    update_sid_cnt(st);

    // Update encoded bandwidth
    if st.opt_dtx_on != 0
        && (st.core_brate == i32::from(SID_2K40) || st.core_brate == i32::from(FRAME_NO_DATA))
    {
        dtx_limit_sid_bandwidth(st);
    }
}

/// `dtx_fx`, first block: an inactive frame after active ones restores the bit rate (and the
/// configuration that goes with it) of the last active, respectively last CNG, frame.
fn dtx_restore_rate_after_active(st: &mut EncoderState) {
    if l_sub(st.last_core_brate, i32::from(SID_2K40)) > 0
        && l_sub(st.last_total_brate_cng, -1) != 0
        && l_sub(st.last_total_brate_cng, st.total_brate) != 0
        && (l_sub(st.last_total_brate_cng, i32::from(ACELP_24K40)) <= 0
            || sub(st.lp_noise, 1280) < 0)
    {
        st.total_brate = st.last_total_brate_cng;
        if !(l_sub(st.total_brate, i32::from(ACELP_7K20)) == 0 && st.opt_sc_vbr != 0) {
            st.opt_sc_vbr = 0;
        }

        st.rf_mode = st.last_rf_mode_cng;
        st.bwidth = st.last_bwidth_cng;
        st.codec_mode = st.last_codec_mode_cng;
    }
    if l_sub(st.last_core_brate, i32::from(SID_2K40)) <= 0
        && l_sub(st.last_total_brate, st.total_brate) != 0
        && (l_sub(st.last_total_brate, i32::from(ACELP_24K40)) <= 0 || sub(st.lp_noise, 1280) < 0)
    {
        st.total_brate = st.last_total_brate;
        if !(l_sub(st.total_brate, i32::from(ACELP_7K20)) == 0 && st.opt_sc_vbr != 0) {
            st.opt_sc_vbr = 0;
        }

        st.opt_rf_on = 0;
        if st.rf_mode != 0
            && st.rf_fec_offset > 0
            && l_sub(st.total_brate, i32::from(ACELP_13K20)) == 0
            && sub(st.bwidth, NB) != 0
        {
            st.opt_rf_on = 1;
        }
        st.rf_mode = st.opt_rf_on;
        st.bwidth = st.last_bwidth;
        match st.total_brate {
            5900 | 7200 | 8000 | 13200 | 32000 | 64000 => st.codec_mode = MODE1,
            9600 | 16400 | 24400 | 48000 | 96000 | 128000 => st.codec_mode = MODE2,
            _ => {}
        }
    }
}

/// `dtx_fx`, second block: this inactive frame is a SID frame or a no-data frame.
fn dtx_select_sid_or_no_data(st: &mut EncoderState) {
    // reset counter
    st.active_fr_cnt = 0;

    if st.opt_amr_wb != 0 {
        st.last_total_brate_cng = -1;
    } else {
        st.last_total_brate_cng = st.total_brate;
        st.last_bwidth_cng = st.bwidth;
        st.last_codec_mode_cng = st.codec_mode;
        st.last_rf_mode_cng = st.rf_mode;
    }

    if st.cnt_sid == 0 {
        // this will be a SID frame
        if st.opt_amr_wb != 0 {
            st.core_brate = i32::from(SID_1K75);
        } else {
            st.core_brate = i32::from(SID_2K40);
        }
    } else {
        // this will be a no data frame
        st.core_brate = i32::from(FRAME_NO_DATA);
    }

    if l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) == 0
        && sub(st.last_core, ACELP_CORE) != 0
        && st.opt_amr_wb == 0
    {
        // force SID frame when switching from HQ core or AMR-WB IO mode into inactive frame in
        // ACELP core when DTX is on
        st.core_brate = i32::from(SID_2K40);
    }

    if sub(st.cng_type, FD_CNG) == 0 && l_sub(st.total_brate, i32::from(ACELP_24K40)) <= 0 {
        // at highest bit-rates, use exclusively LP_CNG
        if l_sub(st.total_brate, i32::from(ACELP_9K60)) == 0
            || l_sub(st.total_brate, i32::from(ACELP_16K40)) == 0
            || l_sub(st.total_brate, i32::from(ACELP_24K40)) == 0
        {
            st.codec_mode = MODE2;
        }
    } else {
        st.cng_type = LP_CNG;
        if st.codec_mode == MODE2 {
            st.lp_cng_mode2 = 1;
        }
        st.codec_mode = MODE1;
    }
}

/// `dtx_fx`, third block: an active frame resets the SID counters and may switch the CNG type.
fn dtx_active_frame(st: &mut EncoderState) {
    st.cnt_sid = 0;

    // change SID update rate
    // first SID update is only 8 (3) frames after the active speech end
    if st.opt_amr_wb == 0 {
        st.max_sid = FIXED_SID_RATE;
    } else {
        st.max_sid = 3; // first SID update is only 3 frames after the active speech end
    }

    if sub(st.interval_sid, st.max_sid) < 0 {
        st.max_sid = st.interval_sid; // change SID update rate
    }

    st.cng_cnt = 0; // reset the counter of CNG frames for averaging

    if sub(st.active_fr_cnt, CNG_TYPE_HO) >= 0 && st.opt_amr_wb == 0 {
        // the thresholds are the background tilt in Q16: 9, 45, 2 and 10
        if sub(st.cng_type, LP_CNG) == 0
            && ((sub(st.input_bwidth, NB) == 0 && l_sub(st.bckr_tilt_lt, 589_824) > 0)
                || (sub(st.input_bwidth, NB) > 0 && l_sub(st.bckr_tilt_lt, 2_949_120) > 0))
        {
            st.cng_type = FD_CNG;
        } else if sub(st.cng_type, FD_CNG) == 0
            && ((sub(st.input_bwidth, NB) == 0 && l_sub(st.bckr_tilt_lt, 131_072) < 0)
                || (sub(st.input_bwidth, NB) > 0 && l_sub(st.bckr_tilt_lt, 655_360) < 0))
        {
            st.cng_type = LP_CNG;
        }
        st.last_total_brate_cng = -1;
    } else if st.opt_amr_wb != 0 {
        st.cng_type = LP_CNG;
    }
    st.active_fr_cnt = add(st.active_fr_cnt, 1);
    st.active_fr_cnt = st.active_fr_cnt.min(200);
}

/// `dtx_fx`, fourth block: the frame energy (Q-7) and, per class, the long-term speech or noise
/// energy with its counter.
fn dtx_update_long_term_energy(st: &mut EncoderState, speech: &[i16], q_speech: i16) {
    let q_speech2 = add(shl(q_speech, 1), 7);
    let mut at = 0;
    for _ in 0..16 {
        let mut l_tmp = l_mult0(speech[at], speech[at]);
        at += 1;
        for _ in 1..L_FRAME / 16 {
            l_tmp = l_mac0(l_tmp, speech[at], speech[at]);
            at += 1;
        }
        st.frame_ener = l_add(st.frame_ener, l_shr(l_tmp, q_speech2)); // Q(-7)
    }

    // Active speech (voiced)
    if sub(st.clas, VOICED_CLAS) == 0 {
        let mut alpha = ALPHA_ENER_SLOW_FX;
        if l_sub(st.frame_ener, st.lt_ener_voiced) > 0 {
            alpha = ALPHA_ENER_FAST_FX; // Q15
        }

        let mut l_tmp = l_sub(st.lt_ener_voiced, st.frame_ener);
        l_tmp = mult_32_16(l_tmp, alpha);
        st.lt_ener_voiced = l_add(l_tmp, st.frame_ener); // Q(-7)

        st.var_dtx_cnt_voiced = add(st.var_dtx_cnt_voiced, 1);
        st.var_dtx_cnt_voiced = st.var_dtx_cnt_voiced.min(MIN_CNT);
    } else if st.opt_amr_wb == 0 {
        // Background noise
        let mut alpha = ALPHA_ENER_SLOW_FX;
        if l_sub(st.frame_ener, st.lt_ener_noise) < 0 {
            alpha = ALPHA_ENER_FAST_FX;
        }

        let mut l_tmp = l_sub(st.lt_ener_noise, st.frame_ener);
        l_tmp = mult_32_16(l_tmp, alpha);
        st.lt_ener_noise = l_add(l_tmp, st.frame_ener); // Q(-7)

        st.var_dtx_cnt_noise = add(st.var_dtx_cnt_noise, 1);
        st.var_dtx_cnt_noise = st.var_dtx_cnt_noise.min(MIN_CNT);
    }
}

/// `dtx_fx`, last block: a SID or no-data frame keeps the bandwidth of the last frame (of the last
/// active frame after a burst), drops channel-aware mode where it does not fit and, in MODE2,
/// limits the bandwidth to what the bit rate allows.
fn dtx_limit_sid_bandwidth(st: &mut EncoderState) {
    st.bwidth = st.last_bwidth;
    if l_sub(st.last_core_brate, i32::from(SID_2K40)) > 0 && l_sub(st.last_total_brate_cng, -1) != 0
    {
        st.bwidth = st.last_bwidth_cng;
    }

    if st.opt_rf_on != 0
        && l_sub(st.total_brate, i32::from(ACELP_13K20)) == 0
        && sub(st.bwidth, NB) == 0
    {
        st.codec_mode = MODE1;
        reset_rf_indices(st);
        st.opt_rf_on = 0;
        st.rf_mode = 0;
    }

    if st.opt_rf_on != 0 && l_sub(st.total_brate, i32::from(ACELP_13K20)) != 0 {
        reset_rf_indices(st);
        st.opt_rf_on = 0;
        st.rf_mode = 0;
    }

    // Set and limit the encoded bandwidth
    if sub(st.codec_mode, MODE2) == 0 {
        let (l_tmp, _lsb) = mpy_32_16_ss(st.total_brate, 5243); // 5243 is 1/50 in Q18. (0+18-15=3)
        let bits_frame_nominal = extract_l(l_shr(l_tmp, 3)); // Q0

        // The reference asserts that the bit rate is one of the EVS rates; for any other the
        // bandwidth is left as it is.
        if let Some(config) = FRAMESIZECONFIG
            .iter()
            .take(FRAME_SIZE_NB as usize)
            .find(|config| sub(config.frame_bits, bits_frame_nominal) == 0)
        {
            let mut bandwidth_min = i16::from(config.bandwidth_min);
            if sub(st.rf_mode, 1) == 0 {
                bandwidth_min = WB;
            }
            st.bwidth = st
                .bwidth
                .min(i16::from(config.bandwidth_max))
                .max(bandwidth_min);
        }
    }
}

/// `log2` of `max(value, 1)` as the reference forms it for the SID decisions: the integer part from
/// the normalisation shift, the fraction from `Log2_norm_lc`, composed to a Q16-style value.
fn log2_of_energy(value: i32) -> i32 {
    let l_tmp = value.max(1);
    let mut exp = norm_l(l_tmp);
    let frac = log2_norm_lc(l_shl(l_tmp, exp));
    exp = sub(30, exp);
    l_comp(exp, frac)
}

/// `10 * log10(a / b)` in Q8 from two energies, through `log2`: `10 log10(2) = 3.0103`.
fn energy_ratio_db_q8(numerator: i32, denominator: i32) -> i16 {
    let mut l_tmp1 = log2_of_energy(numerator);
    l_tmp1 = l_sub(l_tmp1, log2_of_energy(denominator));
    // 10 x Log10(a/b) = 10 x Log10(2) x [Log2(a) - Log2(b)]
    l_tmp1 = mpy_32_16_1(l_tmp1, 24660); // mult by 3.0103 / 4 in Q15
    l_tmp1 = l_shl(l_tmp1, 2 + 8); // mult by 4 and shift left 8 to go in Q24
    round_word(l_tmp1) // now in Q8
}

/// `update_SID_cnt`: the SID counter and update interval (adapted to the estimated SNR), the
/// long-term noise energy reset that forces a SID frame and the size of the CNG history buffer.
fn update_sid_cnt(st: &mut EncoderState) {
    if l_sub(st.core_brate, i32::from(SID_2K40)) == 0
        || l_sub(st.core_brate, i32::from(SID_1K75)) == 0
        || st.core_brate == i32::from(FRAME_NO_DATA)
    {
        // Adapt the SID interval
        if st.var_sid_rate_flag != 0
            && sub(st.var_dtx_cnt_voiced, MIN_CNT) == 0
            && sub(st.var_dtx_cnt_noise, MIN_CNT) == 0
        {
            // EstimatedSNR = 10.0f * log10((0.01f + lt_ener_voiced) / (0.01f + lt_ener_noise))
            let estimated_snr = energy_ratio_db_q8(st.lt_ener_voiced, st.lt_ener_noise);
            if sub(estimated_snr, SNR_H_FX) > 0 {
                st.interval_sid = INT_H;
            } else if sub(estimated_snr, SNR_L_FX) < 0 {
                st.interval_sid = INT_L;
            } else {
                st.interval_sid = extract_h(l_mac(
                    SID_INTERVAL_OFFSET,
                    SID_INTERVAL_SLOPE,
                    estimated_snr,
                ));
            }
            st.interval_sid = st.interval_sid.clamp(INT_L, INT_H);

            if st.opt_amr_wb == 0 || sub(st.max_sid, 3) != 0 {
                st.max_sid = st.interval_sid; // change SID update rate
            }
        }
        if st.opt_dtx_on != 0 && st.cnt_sid != 0 {
            let delta = energy_ratio_db_q8(st.lt_ener_noise, st.lt_ener_last_sid); // Q8
            if sub(delta, LTE_VAR_FX) < 0
                && sub(st.var_dtx_cnt_voiced, MIN_CNT) == 0
                && sub(st.var_dtx_cnt_noise, MIN_CNT) == 0
            {
                // Send SID frame, and reset lt_ener_noise
                st.lt_ener_noise = st.frame_ener;
            }
        } else {
            // If SID frame was sent, update long-term energy
            st.lt_ener_last_sid = st.lt_ener_noise;
        }
        st.cnt_sid = add(st.cnt_sid, 1);

        if st.var_sid_rate_flag != 0 {
            if st.opt_amr_wb != 0 && sub(st.max_sid, 3) == 0 && sub(st.cnt_sid, 3) == 0 {
                // set the size of CNG history buffer for averaging to DTX_HIST_SIZE frames
                // be sure that DTX_HIST_SIZE >= INT_L
                st.cng_hist_size = 3;
            }
            if sub(st.max_sid, 3) != 0 && sub(st.cnt_sid, DTX_HIST_SIZE) == 0 {
                // set the size of CNG history buffer for averaging to 3 frames
                st.cng_hist_size = DTX_HIST_SIZE;
            }
        }
        if st.var_sid_rate_flag == 0 && sub(st.interval_sid, 1) > 0 {
            // set the size of CNG history buffer for averaging to interval_SID frames
            st.cng_hist_size = st.interval_sid;
            if sub(st.cng_hist_size, DTX_HIST_SIZE) > 0 {
                st.cng_hist_size = DTX_HIST_SIZE;
            }
        }
        if sub(st.cnt_sid, st.max_sid) >= 0 {
            // adaptive SID update interval
            st.max_sid = st.interval_sid;
            st.cnt_sid = 0;
        }
    }
}

/// `Round(L_shl(L_Comp(30 - norm - 6, Log2_norm_lc(L_shl(x, norm))), 8))`: `log2` of an energy in
/// Q6 as a Q8 value, the sequence `dtx_hangover_control_fx` repeats for each energy it compares.
fn log2_energy_q8(energy: i32) -> i16 {
    let mut exp = norm_l(energy);
    let fra = log2_norm_lc(l_shl(energy, exp));
    exp = sub(sub(30, exp), 6);
    round_word(l_shl(l_comp(exp, fra), 8))
}

/// The weighted energy estimate of `dtx_hangover_control_fx` (Q6) and the number `m` of hangover
/// frames that went into it, with the LSPs of those frames in `tmp`.
fn hangover_energy_estimate(
    tmp_enr: &[i32; HO_HIST_SIZE as usize],
    tmp_lsp: &[i16; HO_HIST_SIZE as usize * M as usize],
    tmp: &mut [i16; HO_HIST_SIZE as usize * M as usize],
    ptr: usize,
    burst_ho_cnt: i16,
) -> (i32, usize) {
    let mut enr_est = mpy_32_16_1(tmp_enr[ptr], W_DTX_HO_FX[0]); // Q6
    let mut weights = W_DTX_HO_FX[0]; // Q15
    let width = M as usize;
    tmp[..width].copy_from_slice(&tmp_lsp[ptr * width..(ptr + 1) * width]);
    let mut m = 1usize;

    for i in 1..sub(burst_ho_cnt, 2) as usize {
        if l_sub(
            mpy_32_16_1(tmp_enr[ptr - i], ONE_OVER_BUF_H_NRG_FX),
            tmp_enr[ptr],
        ) < 0
            && l_sub(tmp_enr[ptr - i], mpy_32_16_1(tmp_enr[ptr], BUF_L_NRG_FX)) > 0
        {
            enr_est = l_add(enr_est, mpy_32_16_1(tmp_enr[ptr - i], W_DTX_HO_FX[i])); // Q6
            weights = add(weights, W_DTX_HO_FX[i]); // Q15
            let source = (ptr - i) * width;
            tmp[m * width..(m + 1) * width].copy_from_slice(&tmp_lsp[source..source + width]);
            m += 1;
        }
    }

    let mut exp = norm_l(enr_est);
    let mut fra = round_word(l_shl(enr_est, exp));
    let exp2 = norm_s(weights);
    let fra2 = shl(weights, exp2);
    exp = sub(sub(exp, 16), exp2);
    if sub(fra, fra2) > 0 {
        fra = shr(fra, 1);
        exp = sub(exp, 1);
    }
    enr_est = l_shr(l_deposit_l(div_s(fra, fra2)), exp); // Q6
    if l_sub(enr_est, 64) < 0 {
        enr_est = 64; // Q6
    }
    (enr_est, m)
}

/// `dtx_hangover_control_fx`: estimate the CNG energy and LSPs as they would be if the DTX hangover
/// ended at the current frame and set `hangover_terminate_flag` when they are close enough to the
/// current CNG state. Called from `core_encode_openloop` and `acelp_core_enc` with the current
/// frame's LSPs once the hangover counter is above 1 (the reference reads `tmp_enr[burst_ho_cnt-2]`,
/// so a smaller counter is outside the domain and is ignored here).
pub fn dtx_hangover_control(st: &mut EncoderState, lsp_new: &[i16]) {
    if sub(st.burst_ho_cnt, 1) <= 0 {
        return;
    }
    let width = M as usize;
    let mut tmp_lsp = [0i16; HO_HIST_SIZE as usize * M as usize];
    let mut tmp_enr = [0i32; HO_HIST_SIZE as usize];
    let mut tmp = [0i16; HO_HIST_SIZE as usize * M as usize];

    // get current frame exc energy in log2
    let mut enr_new = log2_energy_q8(st.ho_ener_circ[st.ho_circ_ptr as usize]); // Q8
    if enr_new < 0 {
        enr_new = 0;
    }

    // get energies and lsps of hangover frames
    let mut ptr = sub(st.ho_circ_ptr, sub(st.burst_ho_cnt, 1));
    if ptr < 0 {
        ptr = add(st.ho_circ_size, ptr);
    }
    for i in 0..(st.burst_ho_cnt - 1) as usize {
        let source = ptr as usize * width;
        tmp_lsp[i * width..(i + 1) * width]
            .copy_from_slice(&st.ho_lsp_circ[source..source + width]);
        tmp_enr[i] = st.ho_ener_circ[ptr as usize]; // Q6
        ptr = add(ptr, 1);
        if sub(ptr, st.ho_circ_size) == 0 {
            ptr = 0;
        }
    }

    // get estimated CNG energy and lsps assuming terminate hangover at current frame
    let ptr = sub(st.burst_ho_cnt, 2) as usize;
    let (mut enr_est, m) =
        hangover_energy_estimate(&tmp_enr, &tmp_lsp, &mut tmp, ptr, st.burst_ho_cnt);
    let mut enr_est_log = log2_energy_q8(enr_est); // Q8
    let denr_n2e = abs_s(sub(enr_new, enr_est_log)); // Q8

    let current = st.ho_ener_circ[st.ho_circ_ptr as usize];
    if m < 3 {
        enr_est = l_add(mpy_32_16_1(enr_est, 26214), mpy_32_16_1(current, 6554));
    // Q6
    } else {
        enr_est = l_add(mpy_32_16_1(enr_est, 31130), mpy_32_16_1(current, 1638));
        // Q6
    }
    enr_est_log = log2_energy_q8(enr_est);
    if enr_est_log < 0 {
        enr_est_log = 0;
    }

    let (max_idx, _) = hangover_lsf_spread(st.l_frame, &tmp, m);
    let mut lsp_est = [0i16; M as usize];
    if m == 1 {
        lsp_est.copy_from_slice(&tmp[..width]);
    } else if m < 4 {
        for i in 0..width {
            for j in 0..m {
                lsp_est[i] = add(lsp_est[i], tmp[j * width + i]); // Q15
            }
            lsp_est[i] = sub(lsp_est[i], tmp[max_idx[0] * width + i]);
            let s_tmp = div_s(1, sub(m as i16, 1)); // Q15
            lsp_est[i] = mult_r(lsp_est[i], s_tmp);
        }
    } else {
        for i in 0..width {
            for j in 0..m {
                lsp_est[i] = add(lsp_est[i], tmp[j * width + i]); // Q15
            }
            lsp_est[i] = sub(
                lsp_est[i],
                add(tmp[max_idx[0] * width + i], tmp[max_idx[1] * width + i]),
            );
            let s_tmp = div_s(1, sub(m as i16, 2)); // Q15
            lsp_est[i] = mult_r(lsp_est[i], s_tmp);
        }
    }

    let mut dlsp_n2e = 0i16; // Q15
    for i in 0..width {
        dlsp_n2e = add(dlsp_n2e, abs_s(sub(lsp_new[i], lsp_est[i])));
        lsp_est[i] = add(mult_r(26214, lsp_est[i]), mult_r(6554, lsp_new[i])); // Q15
    }

    // get deviation of CNG parameters between newly estimated and current state memory
    let mut dlsp = 0i16;
    let mut s_max = 0i16;
    for i in 0..width {
        let s_tmp = abs_s(sub(st.lsp_cng[i], lsp_est[i])); // Q15
        dlsp = add(dlsp, s_tmp);
        if sub(s_tmp, s_max) > 0 {
            s_max = s_tmp; // Q15
        }
    }
    let denr = abs_s(sub(log2_energy_q8(st.lp_ener), enr_est_log)); // Q8

    // make decision if DTX hangover can be terminated
    st.hangover_terminate_flag = 0;
    if (sub(dlsp, 13107) < 0
        && sub(denr, 359) < 0
        && sub(s_max, 3277) < 0
        && sub(dlsp_n2e, 13107) < 0
        && sub(denr_n2e, 308) < 0
        && st.opt_sc_vbr == 1)
        || (sub(dlsp, 13107) < 0
            && sub(denr, 205) < 0
            && sub(s_max, 3277) < 0
            && sub(dlsp_n2e, 13107) < 0
            && sub(denr_n2e, 205) < 0
            && st.opt_sc_vbr == 0)
    {
        st.hangover_terminate_flag = 1;
    }
}

/// The LSF spread measure of `dtx_hangover_control_fx`: for each of the `m` candidate LSP vectors
/// the squared distance of its LSFs from an even spacing (Q`X6.5536`), and the indices of the two
/// largest. The second element is the pair of those maxima.
fn hangover_lsf_spread(l_frame: i16, tmp: &[i16], m: usize) -> ([usize; 2], [i32; 2]) {
    let width = M as usize;
    let mut max = [0i32; 2];
    let mut max_idx = [0usize; 2];
    for i in 0..m {
        let mut lsf_tmp = [0i16; M as usize];
        let (ftmp, top);
        if sub(l_frame, L_FRAME) == 0 {
            lsp2lsf(
                &tmp[i * width..(i + 1) * width],
                &mut lsf_tmp,
                M,
                i32::from(INT_FS_FX),
            );
            ftmp = 964i16; // Qx2.56
            top = 16384i16;
        } else {
            lsp2lsf(
                &tmp[i * width..(i + 1) * width],
                &mut lsf_tmp,
                M,
                i32::from(INT_FS_16K),
            );
            ftmp = 1205i16; // Qx2.56
            top = 20480i16;
        }
        let s_tmp = sub(top, add(lsf_tmp[width - 1], ftmp)); // Qx2.56
        let mut c = l_mult0(s_tmp, s_tmp); // QX6.5536
        let s_tmp = sub(lsf_tmp[0], ftmp);
        c = l_mac0(c, s_tmp, s_tmp);
        for j in 0..width - 1 {
            let s_tmp = sub(sub(lsf_tmp[j + 1], lsf_tmp[j]), ftmp);
            c = l_mac0(c, s_tmp, s_tmp);
        }
        c = mpy_32_16_1(c, 1928);

        if l_sub(c, max[0]) > 0 {
            max[1] = max[0];
            max_idx[1] = max_idx[0];
            max[0] = c;
            max_idx[0] = i;
        } else if l_sub(c, max[1]) > 0 {
            max[1] = c;
            max_idx[1] = i;
        }
    }
    (max_idx, max)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A started encoder in DTX mode that has run a few frames.
    fn running(amr_wb: bool) -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.opt_dtx_on = 1;
        st.opt_amr_wb = i16::from(amr_wb);
        st.ini_frame = 10;
        st.codec_mode = MODE1;
        st.total_brate = if amr_wb { 12650 } else { 13200 };
        st.last_total_brate = st.total_brate;
        st.last_total_brate_cng = -1;
        st.last_core_brate = st.total_brate;
        st.core_brate = st.total_brate;
        st.last_core = ACELP_CORE;
        st.interval_sid = FIXED_SID_RATE;
        st.max_sid = FIXED_SID_RATE;
        st.cng_hist_size = DTX_HIST_SIZE;
        st
    }

    #[test]
    fn the_first_frame_picks_the_cng_type_of_the_mode() {
        // the core bit rate is -1 until the first frame is coded
        let mut st = Box::new(EncoderState::zeroed());
        st.core_brate = -1;
        st.codec_mode = MODE2;
        st.bckr_tilt_lt = 5 << 16; // above the 2.0 below which FD CNG falls back to LP CNG
        dtx(&mut st, 1, &[0; 256], 0);
        assert_eq!(st.cng_type, FD_CNG);
        assert_eq!(st.active_fr_cnt, add(CNG_TYPE_HO, 1));

        let mut st = Box::new(EncoderState::zeroed());
        st.core_brate = -1;
        st.opt_amr_wb = 1;
        st.codec_mode = MODE2;
        dtx(&mut st, 1, &[0; 256], 0);
        assert_eq!(st.cng_type, LP_CNG);
    }

    #[test]
    fn an_inactive_frame_is_a_sid_frame_first_and_a_no_data_frame_after() {
        let mut st = running(false);
        dtx(&mut st, 0, &[0; 256], 0);
        assert_eq!(st.core_brate, i32::from(SID_2K40));
        assert_eq!(st.cnt_sid, 1);
        assert_eq!(st.active_fr_cnt, 0);
        assert_eq!(st.last_total_brate_cng, 13200);

        dtx(&mut st, 0, &[0; 256], 0);
        assert_eq!(st.core_brate, i32::from(FRAME_NO_DATA));
        assert_eq!(st.cnt_sid, 2);
        // the SID counter wraps at the update interval
        for _ in 0..FIXED_SID_RATE {
            dtx(&mut st, 0, &[0; 256], 0);
        }
        assert!(st.cnt_sid < FIXED_SID_RATE);
    }

    #[test]
    fn amr_wb_io_uses_its_own_sid_rate_and_never_remembers_a_cng_rate() {
        let mut st = running(true);
        dtx(&mut st, 0, &[0; 256], 0);
        assert_eq!(st.core_brate, i32::from(SID_1K75));
        assert_eq!(st.last_total_brate_cng, -1);
    }

    #[test]
    fn an_active_frame_restarts_the_sid_counters() {
        let mut st = running(false);
        st.cnt_sid = 5;
        st.cng_cnt = 4;
        st.active_fr_cnt = 199;
        dtx(&mut st, 1, &[0; 256], 0);
        assert_eq!((st.cnt_sid, st.cng_cnt), (0, 0));
        assert_eq!(st.max_sid, FIXED_SID_RATE);
        assert_eq!(st.active_fr_cnt, 200);

        let mut st = running(true);
        dtx(&mut st, 1, &[0; 256], 0);
        assert_eq!(st.max_sid, 3);
        assert_eq!(st.cng_type, LP_CNG);
    }

    #[test]
    fn the_frame_energy_is_the_scaled_sum_of_squares() {
        let mut st = running(false);
        // 16 blocks of 16 samples of 100: (16 * 100^2) >> 7 = 1250 per block
        dtx(&mut st, 1, &[100; 256], 0);
        assert_eq!(st.frame_ener, 16 * 1250);
        // voiced frames feed the voiced long-term energy, others the noise one
        assert_eq!(st.var_dtx_cnt_noise, 1);
        st.clas = VOICED_CLAS;
        dtx(&mut st, 1, &[100; 256], 0);
        assert_eq!(st.var_dtx_cnt_voiced, 1);
        assert!(st.lt_ener_voiced > 0);
    }

    #[test]
    fn the_estimated_snr_in_q8_follows_ten_log_ten_of_the_energy_ratio() {
        // 20 dB is 5120 in Q8
        let snr = energy_ratio_db_q8(100 << 10, 1 << 10);
        assert!((snr - 5120).abs() < 40, "{snr}");
        assert_eq!(energy_ratio_db_q8(1 << 20, 1 << 20), 0);
        assert!(energy_ratio_db_q8(1 << 10, 1 << 20) < 0);
    }

    #[test]
    fn the_sid_interval_follows_the_snr_between_its_limits() {
        let mut st = running(false);
        st.var_sid_rate_flag = 1;
        st.var_dtx_cnt_voiced = MIN_CNT;
        st.var_dtx_cnt_noise = MIN_CNT;
        st.core_brate = i32::from(SID_2K40);
        // 60 dB: above the upper limit
        st.lt_ener_voiced = 1_000_000 << 8;
        st.lt_ener_noise = 1 << 8;
        update_sid_cnt(&mut st);
        assert_eq!(st.interval_sid, INT_H);
        // 20 dB: below the lower limit
        st.lt_ener_voiced = 100 << 10;
        st.lt_ener_noise = 1 << 10;
        update_sid_cnt(&mut st);
        assert_eq!(st.interval_sid, INT_L);
        // 43 dB: between them
        st.lt_ener_voiced = 20_000 << 10;
        st.lt_ener_noise = 1 << 10;
        update_sid_cnt(&mut st);
        assert!(
            st.interval_sid > INT_L && st.interval_sid < INT_H,
            "{}",
            st.interval_sid
        );
    }

    #[test]
    fn a_sid_frame_in_mode2_limits_the_bandwidth_to_the_rate() {
        let mut st = running(false);
        st.codec_mode = MODE2;
        st.total_brate = 9600;
        st.last_total_brate = 9600;
        st.last_bwidth = 3; // FB
        st.last_core_brate = 9600;
        dtx(&mut st, 0, &[0; 256], 0);
        assert_eq!(st.core_brate, i32::from(SID_2K40));
        // 9.6 kbit/s carries at most super-wideband
        assert!(st.bwidth <= 2, "{}", st.bwidth);
    }

    /// LSPs falling with the index, small enough that the sum of the hangover frames' stays in
    /// 16 bits (the averaging adds them with `add`).
    fn spectrum_lsp() -> [i16; 16] {
        core::array::from_fn(|i| 4000 - 250 * i as i16)
    }

    /// A state with `burst` hangover frames of the same energy and LSPs in the history, the CNG
    /// state at that energy and those LSPs.
    fn hangover_state(burst: i16, energy: i32, lsp: &[i16; 16]) -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.l_frame = L_FRAME;
        st.ho_circ_size = HO_HIST_SIZE;
        st.ho_circ_ptr = burst - 1;
        st.burst_ho_cnt = burst;
        for slot in 0..HO_HIST_SIZE as usize {
            st.ho_ener_circ[slot] = energy;
            st.ho_lsp_circ[slot * 16..(slot + 1) * 16].copy_from_slice(lsp);
        }
        st.lsp_cng = *lsp;
        st.lp_ener = energy;
        st
    }

    #[test]
    fn a_steady_hangover_at_the_cng_state_ends() {
        let lsp = spectrum_lsp();
        for burst in 2..=HO_HIST_SIZE {
            let mut st = hangover_state(burst, 6400, &lsp);
            st.hangover_terminate_flag = 0;
            dtx_hangover_control(&mut st, &lsp);
            assert_eq!(st.hangover_terminate_flag, 1, "burst {burst}");
        }
    }

    #[test]
    fn a_hangover_far_from_the_cng_state_continues() {
        let lsp = spectrum_lsp();
        // the CNG LSPs about a tenth of the range off each
        let mut st = hangover_state(5, 6400, &lsp);
        st.lsp_cng = core::array::from_fn(|i| lsp[i] + 3000);
        st.hangover_terminate_flag = 1;
        dtx_hangover_control(&mut st, &lsp);
        assert_eq!(st.hangover_terminate_flag, 0);

        // the CNG energy four times (12 dB) the hangover's
        let mut st = hangover_state(5, 6400, &lsp);
        st.lp_ener = 6400 * 16;
        st.hangover_terminate_flag = 1;
        dtx_hangover_control(&mut st, &lsp);
        assert_eq!(st.hangover_terminate_flag, 0);
    }

    #[test]
    fn the_sc_vbr_thresholds_are_looser_on_the_energy() {
        let lsp = spectrum_lsp();
        // an energy offset (256, Q8) between the 205 of the plain and the 359 of the SC-VBR limit
        let mut st = hangover_state(5, 6400, &lsp);
        st.lp_ener = 6400 * 2; // one octave: 256 in Q8, between 205 and 359
        dtx_hangover_control(&mut st, &lsp);
        assert_eq!(st.hangover_terminate_flag, 0);
        st.opt_sc_vbr = 1;
        dtx_hangover_control(&mut st, &lsp);
        assert_eq!(st.hangover_terminate_flag, 1);
    }

    #[test]
    fn a_hangover_counter_below_two_leaves_the_flag_alone() {
        let lsp = spectrum_lsp();
        let mut st = hangover_state(1, 6400, &lsp);
        st.hangover_terminate_flag = 1;
        dtx_hangover_control(&mut st, &lsp);
        assert_eq!(st.hangover_terminate_flag, 1);
    }
}
