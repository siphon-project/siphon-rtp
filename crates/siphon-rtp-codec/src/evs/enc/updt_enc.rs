//! TS 26.442 `lib_enc/updt_enc_fx.c`: the encoder's common end-of-frame updates (`updt_enc_fx`)
//! and the updates when the core switches between AMR-WB IO and EVS primary mode
//! (`updt_IO_switch_enc_fx`).
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

use crate::evs::cnst::{
    ACELP_24K40, ALLPASSSECTIONS_STEEP, AMR_WB_CORE, AUDIO, BAND1K2, DELAY_FD_BWE_ENC_NS,
    FRAME_NO_DATA, GAIN_PRED_ORDER, GENERIC, INACTIVE, LPC_SHB_ORDER, L_EXC_MEM, L_FRAME,
    L_FRAME16K, L_FRAME32K, L_FRAME48K, L_INP_MEM, L_LOOK_12K8, L_LOOK_16K, L_SUBFR, L_SUBFR16K, M,
    NB_SUBFR, NB_SUBFR16K, NL_BUFF_OFFSET, NOISE_LEVEL_SP0, NORMAL, PIT16K_MAX, PREEMPH_FAC_16K,
    SID_1K75, TRANSITION, UNVOICED,
};
use crate::evs::com::lsf_tools::{isf2lsf, isp2lsp, lsf2isf, lsp2isp};
use crate::evs::com::lsp_conv_poly::lsp_convert_poly;
use crate::evs::com::preemph::preemph_copy_in_place;
use crate::evs::com::swb_tbe_com::{swb_tbe_reset, wb_tbe_extras_reset};
use crate::evs::com::tools::{copy, scale_sig, set16};
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::swb_tbe_enc::fb_tbe_reset_enc;
use crate::evs::macros::ns2sa;
use crate::evs::rom::{STABLE_ISP_FX, STABLE_LSP_FX, UVWB_AVE_FX};
use crate::itu::basic_ops::{add, mult, mult_r, shl, shr};

/// `updt_enc_fx`: common updates (all frame types). `old_exc` is the frame's excitation buffer
/// (its history precedes the frame by `L_EXC_MEM` samples); `old_bwe_exc` is only read outside
/// AMR-WB IO mode, where the reference passes the excitation buffer of the BWE.
pub fn updt_enc(
    st: &mut EncoderState,
    l_frame: i16,
    coder_type: i16,
    old_exc: &[i16],
    pitch_buf: &[i16],
    es_pred: i16,
    aq: &[i16],
    lsf_new: &[i16],
    lsp_new: &[i16],
    old_bwe_exc: &[i16],
) {
    // update old excitation buffer
    copy(
        &old_exc[l_frame as usize..],
        &mut st.lp_dmem.old_exc,
        L_EXC_MEM,
    );
    if st.opt_amr_wb == 0 {
        copy(
            &old_bwe_exc[L_FRAME32K as usize..],
            &mut st.old_bwe_exc,
            PIT16K_MAX * 2,
        );
    }

    // update old LSP and LSF vector
    copy(lsp_new, &mut st.lsp_old, M);
    copy(lsf_new, &mut st.lsf_old, M);

    // update last coder type
    st.last_coder_type = coder_type;
    if coder_type == INACTIVE
        || (st.bpf_off == 1 && coder_type != AUDIO && coder_type != TRANSITION)
    {
        st.last_coder_type = UNVOICED;
    }

    // this ensures that st->last_coder_type_fx is never set to INACTIVE in case of AVQ inactive
    // because the FEC does not distinguish between GSC inactive and AVQ inactive
    if coder_type == INACTIVE && st.total_brate > i32::from(ACELP_24K40) {
        st.last_coder_type = GENERIC;
    }

    if st.opt_amr_wb != 0
        && coder_type == INACTIVE
        && st.core_brate != i32::from(SID_1K75)
        && st.core_brate != i32::from(FRAME_NO_DATA)
    {
        // overwrite previous coding type to help FEC
        st.last_coder_type = UNVOICED;
    }

    // AC mode (GSC) - in speech we can consider that the last pitch band reached the max
    if coder_type != AUDIO && coder_type != INACTIVE {
        st.mem_last_pit_band = 10 + BAND1K2;
        st.past_dyn_dec = NOISE_LEVEL_SP0 - 1; // tends to speech
        st.noise_lev = NOISE_LEVEL_SP0 - 1; // tends to speech
        st.mid_dyn = add(20 * 128, mult_r(st.mid_dyn, 16384)); // Q7
    }

    // convert old LSP vector from 12kHz domain to 16kHz domain (needed in case of
    // ACELP@12k8 <-> ACELP@16kHz switching)
    if l_frame == L_FRAME {
        st.lsp_old16k = st.lsp_old;
        st.rate_switching_reset_16k_hz =
            lsp_convert_poly(&mut st.lsp_old16k, L_FRAME16K, st.opt_amr_wb);
    }

    // update buffer of old subframe pitch values
    if st.last_l_frame != l_frame {
        if l_frame == L_FRAME {
            for i in 0..NB_SUBFR as usize {
                st.old_pitch_buf[NB_SUBFR as usize + i] =
                    mult_r(26214, st.old_pitch_buf[NB_SUBFR as usize + i + 1]);
            }
        } else {
            for i in (1..=NB_SUBFR as usize).rev() {
                let previous = st.old_pitch_buf[NB_SUBFR as usize + i - 1];
                st.old_pitch_buf[NB_SUBFR as usize + i] = add(mult_r(8192, previous), previous);
            }
            let last = 2 * NB_SUBFR16K as usize;
            st.old_pitch_buf[last - 1] = st.old_pitch_buf[last - 2];
        }
    }
    let tmp = shr(l_frame, 6) as usize;
    st.old_pitch_buf.copy_within(tmp..2 * tmp, 0);
    st.old_pitch_buf[tmp..2 * tmp].copy_from_slice(&pitch_buf[..tmp]);

    // SC-VBR
    st.last_opt_sc_vbr = st.opt_sc_vbr;
    st.last_last_ppp_mode = st.last_ppp_mode;
    st.last_ppp_mode = st.ppp_mode;
    st.last_nelp_mode = st.nelp_mode;

    // core switching updates
    let from = usize::try_from(st.l_frame / L_SUBFR - 1).unwrap_or(0) * (M as usize + 1);
    copy(&aq[from..], &mut st.old_aq_12_8, M + 1);
    st.old_es_pred = es_pred;
}

/// `updt_IO_switch_enc_fx`: common updates for AMR-WB IO mode and EVS primary mode switching.
/// `input_frame` is the input frame length.
pub fn updt_io_switch_enc(st: &mut EncoderState, input_frame: i16) {
    let mut xsp_tmp = [0i16; M as usize];

    if st.last_core == AMR_WB_CORE {
        // switching to EVS primary mode

        // reset onset detection counter
        st.tc_cnt = -1;

        // force safety-net LSFQ in the first frames after the switching
        st.nb_acelp_frames = 0;

        // AMR-WB IO mode uses ISF(ISP), but EVS primary mode LSF(LSP)
        xsp_tmp.copy_from_slice(&STABLE_LSP_FX[..M as usize]);
        let input = st.lsf_old;
        isf2lsf(&input, &mut st.lsf_old, &mut xsp_tmp);
        xsp_tmp.copy_from_slice(&STABLE_LSP_FX[..M as usize]);
        let input = st.lsp_old;
        isp2lsp(&input, &mut st.lsp_old, &mut xsp_tmp, M);
        let input = st.lsp_old1;
        isp2lsp(&input, &mut st.lsp_old1, &mut xsp_tmp, M);

        xsp_tmp.copy_from_slice(&STABLE_LSP_FX[..M as usize]);
        let input = st.lsp_cng;
        isp2lsp(&input, &mut st.lsp_cng, &mut xsp_tmp, M);
        if st.old_enr_index >= 0 {
            // old index is initialized to -1, and may only be updated after it has been
            // calculated properly at least once
            // 32459 = 2/(STEP_SID/STEP_AMR_WB_SID)
            st.old_enr_index = mult(shl(st.old_enr_index, 1), 32459).min(127);
        }
        // Perform preemphasis of the old input signal @16kHz
        st.mem_preemph16k = 0;
        preemph_copy_in_place(
            &mut st.old_inp_16k,
            PREEMPH_FAC_16K,
            L_INP_MEM,
            &mut st.mem_preemph16k,
        );
        scale_sig(&mut st.old_inp_16k, L_INP_MEM, st.prev_q_new);
        // reset TD BWE buffers
        set16(&mut st.old_speech_shb, 0, L_LOOK_16K + L_SUBFR16K);
        set16(&mut st.old_speech_wb, 0, (L_LOOK_12K8 + L_SUBFR) * 5 / 16);
        set16(&mut st.old_bwe_exc, 0, PIT16K_MAX * 2);
        set16(&mut st.old_bwe_exc_extended, 0, NL_BUFF_OFFSET);

        st.bwe_non_lin_prev_scale = 0;
        set16(&mut st.decim_state1, 0, 2 * ALLPASSSECTIONS_STEEP + 1);
        set16(&mut st.decim_state2, 0, 2 * ALLPASSSECTIONS_STEEP + 1);
        set16(&mut st.l_old_wtda_swb, 0, L_FRAME16K);
        set16(&mut st.old_input_wb, 0, ns2sa(16000, DELAY_FD_BWE_ENC_NS));

        wb_tbe_extras_reset(
            &mut st.mem_gen_sh_bexc_filt_down_wb2,
            &mut st.mem_gen_sh_bexc_filt_down_wb3,
        );

        if input_frame >= L_FRAME32K {
            swb_tbe_reset(
                &mut st.mem_csfilt,
                &mut st.mem_gen_sh_bexc_filt_down_shb,
                &mut st.state_lpc_syn,
                &mut st.syn_overlap,
                &mut st.state_syn_shbexc,
                &mut st.tbe_demph,
                &mut st.tbe_premph,
                &mut st.mem_stp_swb,
                &mut st.gain_prec_swb,
            );
        }

        if input_frame == L_FRAME48K {
            set16(&mut st.fb_state_lpc_syn, 0, LPC_SHB_ORDER);
            st.fb_tbe_demph = 0;
            fb_tbe_reset_enc(
                &mut st.elliptic_bpf_2_48k_mem,
                &mut st.prev_fb_energy,
                &mut st.elliptic_bpf_2_48k_mem_fx_q,
                &mut st.prev_fb_energy_fx_q,
            );
        }

        // reset FD BWE buffers
        st.prev_mode = NORMAL;

        // reset the unvoiced/audio signal improvement memories
        st.seed_tcx = 15687;

        st.use_acelp_preq = 0;
    } else {
        // switching to AMR-WB IO mode
        set16(&mut st.mem_ma, 0, M);

        // AMR-WB IO mode uses ISF(ISP), but EVS primary mode LSF(LSP)
        xsp_tmp.copy_from_slice(&STABLE_ISP_FX[..M as usize]);
        let input = st.lsf_old;
        lsf2isf(&input, &mut st.lsf_old, &mut xsp_tmp, M);
        xsp_tmp.copy_from_slice(&STABLE_ISP_FX[..M as usize]);
        let input = st.lsp_old;
        lsp2isp(&input, &mut st.lsp_old, &mut xsp_tmp, M);
        let input = st.lsp_old1;
        lsp2isp(&input, &mut st.lsp_old1, &mut xsp_tmp, M);
        xsp_tmp.copy_from_slice(&STABLE_ISP_FX[..M as usize]);
        let input = st.lsp_cng;
        lsp2isp(&input, &mut st.lsp_cng, &mut xsp_tmp, M);

        if st.old_enr_index >= 0 {
            // old_enr_index is initialized to -1, and may only be updated this way after it has
            // been calculated properly at least once
            st.old_enr_index = mult(st.old_enr_index, 16384).min(63).max(0);
        }
        // gain quantization memory
        set16(&mut st.past_qua_en, -14 * 1024, GAIN_PRED_ORDER);
        // reset VBR signalling
        st.ppp_mode = 0;
        st.nelp_mode = 0;
    }

    // Force SID in case of AMR-WB IO/EVS primary mode switching
    st.cnt_sid = 0;

    // CNG - reset
    st.cng_cnt = 0;
    st.ho_hist_size = 0;
    st.burst_ho_cnt = 0;

    // LP memories
    copy(&UVWB_AVE_FX, &mut st.mem_ar, M);

    // FEC - update adaptive LSF mean vector
    st.lsfoldbfi0 = st.lsf_old;
    st.lsfoldbfi1 = st.lsf_old;
    st.lsf_adaptive_mean = st.lsf_old;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Box<EncoderState> {
        Box::new(EncoderState::zeroed())
    }

    #[test]
    fn updt_enc_keeps_the_excitation_tail_and_the_lsp_lsf_vectors() {
        let mut st = state();
        st.opt_amr_wb = 1;
        st.last_l_frame = L_FRAME;
        st.l_frame = L_FRAME;
        let mut old_exc = [0i16; (L_EXC_MEM + L_FRAME) as usize];
        for (i, value) in old_exc.iter_mut().enumerate() {
            *value = i as i16;
        }
        let lsp: [i16; 16] = core::array::from_fn(|i| 100 + i as i16);
        let lsf: [i16; 16] = core::array::from_fn(|i| 200 + i as i16);
        let aq = [7i16; 4 * 17];
        updt_enc(
            &mut st,
            L_FRAME,
            GENERIC,
            &old_exc,
            &[9; 4],
            5,
            &aq,
            &lsf,
            &lsp,
            &[],
        );
        assert_eq!(st.lp_dmem.old_exc[0], L_FRAME);
        assert_eq!(
            st.lp_dmem.old_exc[(L_EXC_MEM - 1) as usize],
            old_exc[old_exc.len() - 1]
        );
        assert_eq!((st.lsp_old, st.lsf_old), (lsp, lsf));
        assert_eq!(st.old_es_pred, 5);
        assert_eq!(st.old_aq_12_8, [7; 17]);
        assert_eq!(&st.old_pitch_buf[4..8], &[9; 4]);
        assert_eq!(st.last_coder_type, GENERIC);
    }

    #[test]
    fn an_inactive_amr_wb_io_frame_is_remembered_as_unvoiced_for_the_concealment() {
        let mut st = state();
        st.opt_amr_wb = 1;
        st.core_brate = 12650;
        st.last_l_frame = L_FRAME;
        st.l_frame = L_FRAME;
        let old_exc = [0i16; (L_EXC_MEM + L_FRAME) as usize];
        let zero = [0i16; 16];
        updt_enc(
            &mut st,
            L_FRAME,
            INACTIVE,
            &old_exc,
            &[0; 4],
            0,
            &[0; 68],
            &zero,
            &zero,
            &[],
        );
        assert_eq!(st.last_coder_type, UNVOICED);
        // an inactive frame leaves the speech-tendency memories alone
        assert_eq!(st.noise_lev, 0);
    }

    #[test]
    fn a_speech_frame_moves_the_noise_memories_towards_speech() {
        let mut st = state();
        st.last_l_frame = L_FRAME;
        st.l_frame = L_FRAME;
        st.mid_dyn = 1000;
        let old_exc = [0i16; (L_EXC_MEM + L_FRAME) as usize];
        let zero = [0i16; 16];
        let bwe_exc = [0i16; 2 * L_FRAME32K as usize];
        updt_enc(
            &mut st, L_FRAME, GENERIC, &old_exc, &[0; 4], 0, &[0; 68], &zero, &zero, &bwe_exc,
        );
        assert_eq!(st.mem_last_pit_band, 10 + BAND1K2);
        assert_eq!(st.noise_lev, NOISE_LEVEL_SP0 - 1);
        assert_eq!(st.mid_dyn, add(20 * 128, mult_r(1000, 16384)));
    }

    #[test]
    fn switching_to_amr_wb_io_resets_the_gain_predictor_and_the_cng_counters() {
        let mut st = state();
        st.last_core = 0;
        st.old_enr_index = 80;
        st.cng_cnt = 5;
        st.burst_ho_cnt = 3;
        st.ppp_mode = 2;
        st.lsf_old = [1000; 16];
        updt_io_switch_enc(&mut st, 320);
        assert_eq!(st.past_qua_en, [-14 * 1024; 4]);
        assert_eq!(
            (st.cng_cnt, st.burst_ho_cnt, st.ho_hist_size, st.cnt_sid),
            (0, 0, 0, 0)
        );
        assert_eq!(st.ppp_mode, 0);
        assert_eq!(st.old_enr_index, 40);
        assert_eq!(st.mem_ma, [0; 16]);
        assert_eq!(st.mem_ar, UVWB_AVE_FX);
        assert_eq!(st.lsfoldbfi0, st.lsf_old);
        assert_eq!(st.lsf_adaptive_mean, st.lsf_old);
    }

    #[test]
    fn switching_to_primary_mode_resets_the_bandwidth_extension_memories() {
        let mut st = state();
        st.last_core = AMR_WB_CORE;
        st.old_enr_index = 40;
        st.old_bwe_exc.fill(5);
        st.old_speech_shb.fill(5);
        st.prev_mode = 0;
        st.lsp_old = STABLE_LSP_FX;
        st.lsp_old1 = STABLE_LSP_FX;
        st.lsp_cng = STABLE_LSP_FX;
        st.lsf_old = [400; 16];
        updt_io_switch_enc(&mut st, L_FRAME48K);
        assert_eq!(st.tc_cnt, -1);
        assert_eq!(st.nb_acelp_frames, 0);
        assert!(st.old_bwe_exc.iter().all(|&v| v == 0));
        assert!(st.old_speech_shb.iter().all(|&v| v == 0));
        assert_eq!(st.prev_mode, NORMAL);
        assert_eq!(st.seed_tcx, 15687);
        // 40 * 2 * 32459 / 32768, saturated to 127 at most
        assert_eq!(st.old_enr_index, mult(shl(40, 1), 32459));
        assert_eq!(st.mem_preemph16k, 0);
    }
}
