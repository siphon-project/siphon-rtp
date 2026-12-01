//! TS 26.442 `lib_enc/core_switching_enc_fx.c`: preparation of the encoder state for ACELP / HQ
//! core switching (`core_switching_pre_enc_fx`).
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

use crate::evs::cnst::{
    ACELP_CORE, ACELP_LOOK_NS, AMR_WB_CORE, BANDS_MAX, DELAY_CLDFB_NS, DELAY_FD_BWE_ENC_12K8_NS,
    DELAY_FD_BWE_ENC_16K_NS, DELAY_FD_BWE_ENC_NS, DELAY_FIR_RESAMPL_NS, FB_BWE, GENERIC, HQ_CORE,
    INT_FS_16K, INT_FS_FX, L_EXC_MEM, L_FRAME, L_FRAME16K, L_FRAME32K, L_INP_MEM, L_LOOK_16K,
    L_SUBFR, L_SUBFR16K, M, MODE2, NB_SUBFR, NORMAL, PIT16K_MAX, PPP_NELP_2K80, SPT_SHORTEN_SBNUM,
    SWB_BWE, TCX_10_CORE, TCX_20_CORE, WB_BWE,
};
use crate::evs::com::lsf_tools::lsf2lsp;
use crate::evs::com::lsp_conv_poly::lsp_convert_poly;
use crate::evs::com::tools::{copy, set16, set32};
use crate::evs::enc::gp_clip::init_gp_clip;
use crate::evs::enc::state::EncoderState;
use crate::evs::macros::{ns2sa, ns2sa_fx2};
use crate::evs::rom::{GEWB_AVE_FX, TRWB2_AVE_FX, TRWB_AVE_FX};
use crate::itu::basic_ops::{add, sub};

/// `core_switching_pre_enc_fx`: preprocessing (preparing) for ACELP/HQ core switching. The
/// reference's `mem` is always `&st->LPDmem`, so the function works on the state's own.
/// `old_inp_12k8` and `old_inp_16k` are the old input signals at 12.8 and 16 kHz (the AMR-WB IO
/// encoder passes none, and the reference only reads them when switching to a SWB or FB bandwidth
/// extension, which AMR-WB IO never does).
pub fn core_switching_pre_enc(
    st: &mut EncoderState,
    old_inp_12k8: Option<&[i16]>,
    old_inp_16k: Option<&[i16]>,
) {
    // Mode switching
    if st.last_codec_mode == MODE2 {
        st.mem_deemph = st.lp_dmem.syn[M as usize];

        st.mem_syn1 = st.lp_dmem.mem_syn2;

        st.igf = 0;

        if st.last_core != ACELP_CORE {
            // reset BWE memories
            set16(&mut st.old_bwe_exc, 0, PIT16K_MAX * 2);
            st.bwe_non_lin_prev_scale = 0;
        }

        set16(
            &mut st.old_syn_12k8_16k,
            0,
            ns2sa(16000, DELAY_FD_BWE_ENC_NS),
        );

        if st.last_core == TCX_20_CORE || st.last_core == TCX_10_CORE {
            st.last_core = HQ_CORE;

            set32(&mut st.last_ni_gain, 0, BANDS_MAX);
            set16(&mut st.last_env, 0, BANDS_MAX);
            st.last_max_pos_pulse = 0;

            st.mode_count = 0;
            st.mode_count1 = 0;

            set16(&mut st.prev_swb_peak_pos, 0, SPT_SHORTEN_SBNUM);
            st.prev_frm_hfe2 = 0;
            st.prev_stab_hfe2 = 0;

            // ALDO overlap windowed past: also used in MODE2 but for other MDCT-LB
            set16(&mut st.old_out, 0, L_FRAME32K);
        }

        if st.l_frame == L_FRAME16K && st.last_l_frame == L_FRAME {
            st.lsp_old16k = st.lsp_old;
            st.rate_switching_reset_16k_hz = lsp_convert_poly(&mut st.lsp_old16k, st.l_frame, 0);
        }

        st.use_acelp_preq = 0;
    }

    if add(st.last_core, 1) == 0 && st.core == HQ_CORE {
        // very first frame is HQ_CORE
        st.last_core = HQ_CORE;
    }

    if st.core == HQ_CORE && (st.last_core == ACELP_CORE || st.last_core == AMR_WB_CORE) {
        // HQ init
        set32(&mut st.last_ni_gain, 0, BANDS_MAX);
        set16(&mut st.last_env, 0, BANDS_MAX);
        st.last_max_pos_pulse = 0;

        st.mode_count = 0;
        st.mode_count1 = 0;

        set16(&mut st.prev_swb_peak_pos, 0, SPT_SHORTEN_SBNUM);
        st.prev_frm_hfe2 = 0;
        st.prev_stab_hfe2 = 0;

        set16(&mut st.old_out, 0, L_FRAME32K);
    }

    // Here we only handle cases where last_ppp and last_nelp not updated when coming from CodecB
    // or other cores within ACELP_CORE if switching from another bitarate to vbr, last_ppp and
    // last_nelp is always updated in the previous frame
    if st.core == ACELP_CORE && (st.last_core != ACELP_CORE || st.last_codec_mode == MODE2) {
        st.last_last_ppp_mode = 0;
        st.last_ppp_mode = 0;
        st.last_nelp_mode = 0;
    }

    if st.core == ACELP_CORE
        && (st.last_core != ACELP_CORE
            || st.last_codec_mode == MODE2
            || st.last_total_brate <= i32::from(PPP_NELP_2K80))
    {
        st.act_count = 3;
        st.uv_count = 0;
    }

    if (st.core == ACELP_CORE || st.core == AMR_WB_CORE) && st.last_core == HQ_CORE {
        if st.l_frame == L_FRAME16K {
            st.lsf_old = TRWB2_AVE_FX;
            lsf2lsp(&st.lsf_old, &mut st.lsp_old, M, i32::from(INT_FS_16K));
        } else {
            st.lsf_old = TRWB_AVE_FX;
            lsf2lsp(&st.lsf_old, &mut st.lsp_old, M, i32::from(INT_FS_FX));
        }

        st.mem_deemph = 0;
        st.lp_dmem.syn[M as usize] = 0;
        set16(&mut st.lp_dmem.mem_syn2, 0, M);
        set16(&mut st.lp_dmem.mem_syn, 0, M);
        set16(&mut st.mem_syn1, 0, M);
        st.nb_acelp_frames = 0;

        // Reset ACELP parameters
        set16(&mut st.mem_ma, 0, M);
        copy(&GEWB_AVE_FX, &mut st.mem_ar, M);
        st.lp_dmem.mem_w0 = 0;
        st.lp_dmem.tilt_code = 0;
        init_gp_clip(&mut st.clip_var);
        st.lp_dmem.gc_threshold = 0;

        set16(&mut st.dm.prev_gain_pit, 0, 6);
        st.dm.prev_state = 0;
        st.dm.prev_gain_code = 0;

        st.last_coder_type = GENERIC;

        let mut tmp16 = add(NB_SUBFR, 1);
        if st.l_frame == L_FRAME {
            tmp16 = NB_SUBFR;
        }

        st.old_pitch_buf
            .copy_within(tmp16 as usize..2 * tmp16 as usize, 0);
        set16(&mut st.old_pitch_buf[tmp16 as usize..], L_SUBFR, tmp16);

        // Reset old ACELP buffers
        set16(&mut st.lp_dmem.old_exc, 0, L_EXC_MEM);
        set16(&mut st.old_bwe_exc, 0, PIT16K_MAX * 2);

        // reset BWE memories
        st.bwe_non_lin_prev_scale = 0;
        set16(
            &mut st.old_syn_12k8_16k,
            0,
            ns2sa(16000, DELAY_FD_BWE_ENC_NS),
        );
    }

    if st.input_fs >= 16000 && st.last_extl != WB_BWE && st.extl == WB_BWE {
        if st.last_extl != SWB_BWE && st.last_extl != FB_BWE {
            st.prev_mode = NORMAL;
            st.modeCount = 0;
        }

        st.prev_l_swb_norm1 = 8;
    }

    if (st.input_fs >= 32000 && st.last_extl != SWB_BWE && st.extl == SWB_BWE)
        || (st.input_fs >= 48000 && st.last_extl != FB_BWE && st.extl == FB_BWE)
    {
        // we are switching to SWB BWE - reset SWB BWE buffers
        let sample_delay_hp;
        let sample_delay_lp;

        if st.l_frame == L_FRAME {
            sample_delay_hp = ns2sa(
                16000,
                ACELP_LOOK_NS + DELAY_FD_BWE_ENC_12K8_NS + DELAY_FIR_RESAMPL_NS - DELAY_CLDFB_NS,
            );
            sample_delay_lp = ns2sa(12800, ACELP_LOOK_NS + DELAY_FD_BWE_ENC_12K8_NS);

            if let Some(old_inp_12k8) = old_inp_12k8 {
                let from = (sub(add(L_INP_MEM, L_FRAME), sample_delay_lp)) as usize;
                copy(&old_inp_12k8[from..], &mut st.old_input_lp, sample_delay_lp);
            }
        } else {
            sample_delay_hp = ns2sa(
                16000,
                ACELP_LOOK_NS + DELAY_FD_BWE_ENC_16K_NS + DELAY_FIR_RESAMPL_NS - DELAY_CLDFB_NS,
            );
            sample_delay_lp = ns2sa(16000, ACELP_LOOK_NS + DELAY_FD_BWE_ENC_16K_NS);
            if let Some(old_inp_16k) = old_inp_16k {
                let from = (sub(add(L_INP_MEM, L_FRAME), sample_delay_lp)) as usize;
                copy(&old_inp_16k[from..], &mut st.old_input_lp, sample_delay_lp);
            }
        }

        let tmp = sub(add(L_LOOK_16K, L_SUBFR16K), sample_delay_hp) as usize;
        let hp = sample_delay_hp as usize;
        st.new_input_hp[..hp].copy_from_slice(&st.old_speech_shb[tmp..tmp + hp]);

        if st.last_extl != WB_BWE {
            st.prev_mode = NORMAL;
            st.modeCount = 0;
        }
        st.energy_lf = 0;
        st.prev_l_swb_norm1 = 8; // 8.0 in Q0
        st.energy_lt_fx_exp = 30; // Set to a High Exponent so it is 1^-30
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Box<EncoderState> {
        Box::new(EncoderState::zeroed())
    }

    #[test]
    fn a_frame_after_the_hq_core_restarts_the_acelp_memories() {
        let mut st = state();
        st.core = AMR_WB_CORE;
        st.last_core = HQ_CORE;
        st.l_frame = L_FRAME;
        st.lp_dmem.mem_w0 = 99;
        st.lp_dmem.old_exc.fill(4);
        st.nb_acelp_frames = 7;
        core_switching_pre_enc(&mut st, None, None);
        assert_eq!(st.lsf_old, TRWB_AVE_FX);
        assert_eq!(st.lp_dmem.mem_w0, 0);
        assert!(st.lp_dmem.old_exc.iter().all(|&v| v == 0));
        assert_eq!(st.nb_acelp_frames, 0);
        assert_eq!(st.last_coder_type, GENERIC);
        assert_eq!(st.mem_ar, GEWB_AVE_FX);
    }

    #[test]
    fn a_frame_after_mode_two_takes_the_synthesis_memories_over() {
        let mut st = state();
        st.core = AMR_WB_CORE;
        st.last_core = ACELP_CORE;
        st.last_codec_mode = MODE2;
        st.lp_dmem.syn[M as usize] = 321;
        st.lp_dmem.mem_syn2 = [5; 16];
        st.l_frame = L_FRAME;
        core_switching_pre_enc(&mut st, None, None);
        assert_eq!(st.mem_deemph, 321);
        assert_eq!(st.mem_syn1, [5; 16]);
        assert_eq!(st.last_core, ACELP_CORE);
    }

    #[test]
    fn a_tcx_frame_before_the_switch_counts_as_the_hq_core() {
        let mut st = state();
        st.core = AMR_WB_CORE;
        st.last_core = TCX_20_CORE;
        st.last_codec_mode = MODE2;
        st.lp_dmem.syn[M as usize] = 321;
        st.l_frame = L_FRAME;
        core_switching_pre_enc(&mut st, None, None);
        // the TCX core becomes HQ, and the ACELP memories restart as after any HQ frame
        assert_eq!(st.last_core, HQ_CORE);
        assert_eq!(st.mem_deemph, 0);
        assert_eq!(st.lsf_old, TRWB_AVE_FX);
    }

    #[test]
    fn a_frame_in_the_same_amr_wb_io_core_changes_nothing() {
        let mut st = state();
        st.core = AMR_WB_CORE;
        st.last_core = AMR_WB_CORE;
        st.last_codec_mode = 1;
        st.l_frame = L_FRAME;
        st.last_extl = -1;
        st.extl = -1;
        st.input_fs = 16000;
        st.mem_deemph = 17;
        let before = st.lsf_old;
        core_switching_pre_enc(&mut st, None, None);
        assert_eq!(st.mem_deemph, 17);
        assert_eq!(st.lsf_old, before);
        assert_eq!(st.last_core, AMR_WB_CORE);
    }
}
