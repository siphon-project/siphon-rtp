//! TS 26.442 `lib_enc/core_enc_reconf.c`: reconfiguration of the core coder after a change of
//! bit rate, bandwidth or codec mode.

use crate::evs::cnst::{
    ACELP_13K20, ACELP_16K40, ACELP_24K40, ACELP_32K, FORMANT_SHARPENING_G1, FORMANT_SHARPENING_G2,
    G_LPC_RECOVERY_BITS, LOWRATE_TCXLPC_MAX_BR, MAX_TEC_SMOOTHING_DEG, MODE1, NB, SWB, WB,
};
use crate::evs::com::bits_alloc::bits_alloc_init_config_acelp;
use crate::evs::com::core_com_config::get_tcx_ltp;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{SCALETCXTABLE, STARTLINESWB, STARTLINEWB};
use crate::itu::basic_ops::{add, sub};

/// `core_coder_reconfig`: derive the ACELP / TCX configuration, the header sizes, the noise
/// substitution start line and the memories a change of rate invalidates.
pub fn core_coder_reconfig(st: &mut EncoderState) {
    // Configuration of ACELP
    bits_alloc_init_config_acelp(
        st.total_brate,
        st.narrow_band,
        st.nb_subfr,
        &mut st.acelp_cfg,
    );

    // Configuration of partial copy
    st.acelp_cfg_rf.mode_index = 1;
    st.acelp_cfg_rf.mid_lpc = 0;
    st.acelp_cfg_rf.mid_lpc_enable = 0;
    st.acelp_cfg_rf.pre_emphasis = 0;
    st.acelp_cfg_rf.formant_enh = 1;
    st.acelp_cfg_rf.formant_tilt = 1;
    st.acelp_cfg_rf.voice_tilt = 1;
    st.acelp_cfg_rf.formant_enh_num = FORMANT_SHARPENING_G1;
    st.acelp_cfg_rf.formant_enh_den = FORMANT_SHARPENING_G2;

    st.nb_bits_header_tcx = 2; // Mode(1) + Last_mode(1)
    if st.tcxonly == 0 {
        st.nb_bits_header_ace = 4;
        st.nb_bits_header_tcx = st.nb_bits_header_ace;
        if st.tcx_cfg.lfac_next <= 0 {
            // No Last_mode
            st.nb_bits_header_ace = sub(st.nb_bits_header_ace, 1);
        }
    }
    if st.tcxonly != 0 {
        st.nb_bits_header_tcx = add(st.nb_bits_header_tcx, 2);
    }

    // Switch off TCX or ACELP?
    if st.sr_core == 12800 {
        st.acelp_enabled = 0;
        if st.restricted_mode & 1 != 0 {
            st.acelp_enabled = 1;
        }
        st.tcx20_enabled = 0;
        if st.restricted_mode & 2 != 0 {
            st.tcx20_enabled = 1;
        }
    }

    st.curr_energy_hf = 1_073_725_440; // 65535.0f Q14: prevent block switch
    st.prev_energy_hf = st.curr_energy_hf;
    st.curr_energy_hf_e = 17;

    // The reference asserts that some core stays enabled here (not instrumented).

    // TCX-LTP
    st.tcxltp = get_tcx_ltp(st.sr_core);

    // Use for 12.8 kHz sampling rate and low bitrates, the conventional pulse search -> better SNR
    st.acelp_autocorr = 1;
    if st.total_brate <= 9600 && st.sr_core == 12800 {
        st.acelp_autocorr = 0;
    }

    {
        // Get bandwidth mode
        let bandwidth_mode: i16 = if st.narrow_band != 0 {
            0
        } else if st.sr_core <= 16000 {
            1
        } else {
            2
        };

        // Scale TCX for non-active frames to adjust loudness with ACELP
        st.tcx_cfg.na_scale = 32767; // 1.0f Q15
        if sub(bandwidth_mode, 2) < 0 && st.tcxonly == 0 {
            for (index, setup) in SCALETCXTABLE.iter().enumerate() {
                if sub(bandwidth_mode, setup.bwmode) == 0
                    && st.total_brate >= setup.bitrate_from
                    && st.total_brate < setup.bitrate_to
                {
                    // A channel-aware frame takes the previous row; the reference has no row before
                    // the first (it would read before the table), so the first row is kept there.
                    let row = if st.rf_mode != 0 {
                        index.saturating_sub(1)
                    } else {
                        index
                    };
                    st.tcx_cfg.na_scale = SCALETCXTABLE[row].scale;
                    break;
                }
            }
        }
    }

    st.enable_tcx_lpc = 0;
    if sub(st.lpc_quantization, 1) == 0
        && (st.total_brate <= i32::from(LOWRATE_TCXLPC_MAX_BR) || st.rf_mode != 0)
    {
        st.enable_tcx_lpc = 1;
    }
    if st.ini_frame == 0 || sub(st.last_codec_mode, MODE1) == 0 {
        st.env_weighted = 0;
    }

    if sub(st.bwidth, SWB) == 0
        && (st.total_brate == i32::from(ACELP_16K40) || st.total_brate == i32::from(ACELP_24K40))
    {
        if st.tec_tfa == 0 {
            st.tec_enc.lo_buffer[..MAX_TEC_SMOOTHING_DEG as usize].fill(0);
        }
        st.tec_tfa = 1;
    } else {
        st.tec_tfa = 0;
    }

    st.enable_plc_waveadjust = 0;
    if st.total_brate >= 48000 {
        st.enable_plc_waveadjust = 1;
    }

    st.glr = 0;
    if st.total_brate == 9600 || st.total_brate == 16400 || st.total_brate == 24400 {
        st.glr = 1;
    }
    if st.glr != 0 {
        st.nb_bits_header_ace = add(st.nb_bits_header_ace, G_LPC_RECOVERY_BITS);
    }

    // The tables' last index bounds `frame_size_index`; `s_min` / `s_max` keep it in range.
    let rf_back = i16::from(st.rf_mode != 0);
    let frame_size_index = i32::from(st.frame_size_index) - i32::from(rf_back);
    if sub(st.bwidth, NB) == 0 || sub(st.bwidth, WB) == 0 {
        let index = (STARTLINEWB.len() as i32 - 1).min(frame_size_index.max(3));
        st.nm_start_line = STARTLINEWB[index as usize];
    } else {
        // SWB or FB
        let index = (STARTLINESWB.len() as i32 - 1).min(frame_size_index.max(3) - 3);
        st.nm_start_line = STARTLINESWB[index as usize];
    }

    if st.total_brate < i32::from(ACELP_24K40)
        && (st.total_brate > st.last_total_brate || sub(st.last_codec_mode, MODE1) == 0)
    {
        // low-freq memQuantZeros must be reset partially if bitrate increased
        let count = usize::try_from(st.nm_start_line)
            .unwrap_or(0)
            .min(st.mem_quant_zeros.len());
        st.mem_quant_zeros[..count].fill(0);
    } else if st.total_brate >= i32::from(ACELP_24K40)
        && st.total_brate <= i32::from(ACELP_32K)
        && st.last_total_brate >= i32::from(ACELP_13K20)
        && st.last_total_brate < i32::from(ACELP_24K40)
    {
        // memQuantZeros won't be updated
        let count = usize::try_from(st.l_frame)
            .unwrap_or(0)
            .min(st.mem_quant_zeros.len());
        st.mem_quant_zeros[..count].fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured(
        total_brate: i32,
        bwidth: i16,
        sr_core: i32,
        frame_size_index: i16,
    ) -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.total_brate = total_brate;
        st.bwidth = bwidth;
        st.sr_core = sr_core;
        st.frame_size_index = frame_size_index;
        st.nb_subfr = 4;
        st.restricted_mode = 3;
        st.tcxonly = i8::from(total_brate > 32000);
        st.l_frame = 256;
        st.ini_frame = 1;
        st.last_codec_mode = 2;
        st
    }

    #[test]
    fn the_9_6_kbit_rate_enables_the_gain_recovery_and_the_conventional_pulse_search() {
        let mut st = configured(9600, WB, 12800, 3);
        core_coder_reconfig(&mut st);
        assert_eq!(st.glr, 1);
        assert_eq!(st.acelp_autocorr, 0);
        assert_eq!(st.enable_plc_waveadjust, 0);
        assert_eq!(st.nb_bits_header_ace, 4 - 1 + G_LPC_RECOVERY_BITS); // lfacNext is 0
        assert_eq!(st.nm_start_line, STARTLINEWB[3]);
        assert_eq!(st.curr_energy_hf, 1_073_725_440);
    }

    #[test]
    fn a_tcx_only_rate_adds_two_header_bits_and_enables_plc_wave_adjustment() {
        let mut st = configured(48000, SWB, 25600, 9);
        core_coder_reconfig(&mut st);
        assert_eq!(st.nb_bits_header_tcx, 2 + 2);
        assert_eq!(st.enable_plc_waveadjust, 1);
        assert_eq!(st.tcx_cfg.na_scale, 32767);
        assert_eq!(st.nm_start_line, STARTLINESWB[6]);
    }

    #[test]
    fn a_rate_increase_clears_the_low_quantisation_memory_up_to_the_start_line() {
        let mut st = configured(13200, WB, 12800, 5);
        st.last_total_brate = 8000;
        st.mem_quant_zeros.fill(1);
        core_coder_reconfig(&mut st);
        let start = usize::try_from(st.nm_start_line).unwrap_or(0);
        assert!(st.mem_quant_zeros[..start].iter().all(|&v| v == 0));
        assert!(st.mem_quant_zeros[start..].iter().all(|&v| v == 1));
    }
}
