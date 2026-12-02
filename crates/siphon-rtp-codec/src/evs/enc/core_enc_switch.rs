//! TS 26.442 `lib_enc/core_enc_switch.c`: the switch of the core coder to another bit rate or
//! bandwidth in MODE2-style core coding (`core_coder_mode_switch`).
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::{mpy_32_16_1, mult_32_16};
use crate::evs::cnst::{
    ACELP_32K, AMR_WB_CORE, FB, FB_TBE, FRAME_SIZE_NB, FSCALE_DENOM, LPC_SHB_ORDER, L_SHB_LAHEAD,
    M, MODE1, NB, SWB, SWB_TBE, WB, WB_TBE,
};
use crate::evs::com::core_com_config::{
    get_core_samplerate_mode2, get_ctx_hm, get_igf_present, get_num_tcx_coded_lines, get_resq,
    get_restricted_mode, get_tcx_bandwidth, get_tcx_lpc_shaped_ari, get_tcxonly, get_tns_allowed,
    sr2fscale,
};
use crate::evs::com::lpc_tools::e_lpc_lsp_unweight;
use crate::evs::com::tcx_utils::init_tns_configs;
use crate::evs::com::tools::set16;
use crate::evs::enc::core_enc_init::init_coder_ace_plus;
use crate::evs::enc::core_enc_reconf::core_coder_reconfig;
use crate::evs::enc::igf_enc::igf_enc_set_mode;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::swb_tbe_enc::tbe_reset_enc;
use crate::evs::rom::{BWMODE2FS, FRAMESIZECONFIG};
use crate::itu::basic_ops::{extract_l, l_shl, l_shr, l_sub, sub};

/// `core_coder_mode_switch`: reconfigure the core for `bitrate` and `bandwidth_in`. When only the
/// bit rate changes (same `fscale`, not coming from AMR-WB IO, no forced WB switch) the TCX / IGF /
/// TNS configuration and the frame size are updated in place, otherwise the whole core is
/// re-initialised (`init_coder_ace_plus`). Then the TBE buffers and the LPC envelope weighting are
/// brought in line with the new configuration.
pub fn core_coder_mode_switch(st: &mut EncoderState, bandwidth_in: i16, bitrate: i32, shift: i16) {
    let bandwidth = bandwidth_in;
    let mut switch_wb: i16 = 0;
    let mut b_switch_from_amrwb_io: i16 = 0;

    if sub(st.last_core, AMR_WB_CORE) == 0 {
        b_switch_from_amrwb_io = 1;
    }

    let sr_core = get_core_samplerate_mode2(bitrate, bandwidth, st.rf_mode);
    let fscale = sr2fscale(sr_core);

    if sub(bandwidth, WB) >= 0
        && i32::from(fscale) == i32::from(FSCALE_DENOM) * 16000 / 12800
        && sub(fscale, st.fscale) == 0
        && ((l_sub(bitrate, 32000) > 0 && st.tcxonly == 0)
            || (l_sub(bitrate, 32000) <= 0 && st.tcxonly != 0))
    {
        switch_wb = 1;
    }

    if sub(st.last_codec_mode, MODE1) == 0 {
        switch_wb = 1; // force init when coming from MODE1
    }

    if l_sub(st.last_total_brate, i32::from(ACELP_32K)) > 0
        && l_sub(st.total_brate, i32::from(ACELP_32K)) <= 0
    {
        switch_wb = 1; // force init when coming from MODE1
    }

    if sub(fscale, st.fscale) == 0 && b_switch_from_amrwb_io == 0 && switch_wb == 0 {
        st.total_brate = bitrate;
        st.sr_core = sr_core;
        st.l_frame = extract_l(mult_32_16(st.sr_core, 0x0290));
        // the reference asserts L_frame == sr_core / 50
        st.tcxonly = get_tcxonly(st.total_brate);

        // bits_frame_nominal = (int)((float)L_frame / (float)fscale) * (float)FSCALE_DENOM / 128
        // * (float)bitrate / 100 + 0.49f
        let tmp32 = l_shl(st.total_brate, 1);
        st.bits_frame_nominal = extract_l(l_shr(mpy_32_16_1(tmp32, 20972), 6)); // 20972 = 0.01 * 64 * 32768

        st.igf = i16::from(get_igf_present(bitrate, bandwidth, st.rf_mode));

        // switch IGF configuration
        if st.igf != 0 {
            let _ = igf_enc_set_mode(&mut st.h_igf_enc, st.total_brate, bandwidth, st.rf_mode);
        }

        st.tcx_cfg.tcx_coded_lines = get_num_tcx_coded_lines(bandwidth);
        st.tcx_cfg.bandwidth = get_tcx_bandwidth(st.bwidth);
        st.tcx_cfg.tcx_rate_loop_opt = 0;
        if st.tcxonly != 0 {
            st.tcx_cfg.tcx_rate_loop_opt = 2;
        }
        st.tcx_cfg.ctx_hm = get_ctx_hm(st.total_brate, st.rf_mode);
        st.tcx_cfg.resq = get_resq(st.total_brate);
        st.tcx_lpc_shaped_ari = get_tcx_lpc_shaped_ari(st.total_brate, bandwidth, st.rf_mode);

        if st.tcx_cfg.resq != 0 && st.tcxonly == 0 {
            st.tcx_cfg.tcx_rate_loop_opt = 1;
        }

        st.tcx_cfg.f_is_tns_allowed = get_tns_allowed(st.total_brate, st.igf);
        if st.tcx_cfg.f_is_tns_allowed != 0 {
            init_tns_configs(
                BWMODE2FS[bandwidth as usize],
                st.tcx_cfg.tcx_coded_lines,
                &mut st.tcx_cfg.tns_config,
                st.h_igf_enc.info_stop_frequency,
                st.total_brate,
            );
        }

        st.narrow_band = 0;
        if sub(st.bwidth, NB) == 0 {
            st.narrow_band = 1;
        }

        if st.narrow_band != 0 {
            st.min_band = 1;
            st.max_band = 16;
        } else {
            st.min_band = 0;
            st.max_band = 19;
        }

        for i in 0..FRAME_SIZE_NB {
            if sub(
                FRAMESIZECONFIG[i as usize].frame_bits,
                st.bits_frame_nominal,
            ) == 0
            {
                st.frame_size_index = i;
                st.bits_frame = FRAMESIZECONFIG[i as usize].frame_bits;
                st.bits_frame_core = FRAMESIZECONFIG[i as usize].frame_net_bits;
                break;
            }
        }

        st.restricted_mode = get_restricted_mode(st.total_brate, 0);

        core_coder_reconfig(st);
    } else {
        st.igf = i16::from(get_igf_present(bitrate, bandwidth, st.rf_mode));
        let _ = init_coder_ace_plus(st, shift);
    }

    if st.igf != 0 {
        if (sub(st.bwidth, WB) == 0 && sub(st.last_extl, WB_TBE) != 0)
            || (sub(st.bwidth, SWB) == 0 && sub(st.last_extl, SWB_TBE) != 0)
            || (sub(st.bwidth, FB) == 0 && sub(st.last_extl, FB_TBE) != 0)
        {
            // reset TBE buffers as previous frame wasn't using TBE
            let bwidth = st.bwidth;
            tbe_reset_enc(st, bwidth);
        } else {
            set16(&mut st.state_lpc_syn, 0, LPC_SHB_ORDER);
            set16(&mut st.state_syn_shbexc, 0, L_SHB_LAHEAD);
            set16(&mut st.mem_stp_swb, 0, LPC_SHB_ORDER);
            set16(&mut st.mem_zero_swb, 0, LPC_SHB_ORDER);
            st.gain_prec_swb = 16384;
        }
    }

    if st.env_weighted != 0 && st.enable_tcx_lpc == 0 {
        // Unweight the envelope: the LSPs are converted in place
        let lsp_old = st.lsp_old;
        let _ = e_lpc_lsp_unweight(&lsp_old, &mut st.lsp_old, &mut st.lsf_old, st.inv_gamma, M);
        st.env_weighted = 0;
    }

    st.enable_plc_waveadjust = 0;
    if l_sub(bitrate, 48000) >= 0 {
        st.enable_plc_waveadjust = 1;
    }

    if l_sub(st.last_total_brate, 32000) > 0 || sub(st.last_codec_mode, MODE1) == 0 {
        st.glr_reset = 1;
    }
}
