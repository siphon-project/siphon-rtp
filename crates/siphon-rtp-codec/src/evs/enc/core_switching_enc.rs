//! TS 26.442 `lib_enc/core_switching_enc_fx.c`: preparation of the encoder state for ACELP / HQ
//! core switching (`core_switching_pre_enc_fx`, `core_switching_hq_prepare_enc_fx`).
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

use crate::evs::cnst::{
    ACELP_11K60, ACELP_14K80, ACELP_22K60, ACELP_24K40, ACELP_8K00, AUDIODELAYBITS, L_FRAME8K,
    NOOFGAINBITS1, N_ZERO_8, SWITCH_OVERLAP_8K, TRANSITION,
};
use crate::evs::cnst::{
    ACELP_CORE, ACELP_LOOK_NS, AMR_WB_CORE, BANDS_MAX, DELAY_CLDFB_NS, DELAY_FD_BWE_ENC_12K8_NS,
    DELAY_FD_BWE_ENC_16K_NS, DELAY_FD_BWE_ENC_NS, DELAY_FIR_RESAMPL_NS, FB_BWE, GENERIC, HQ_CORE,
    INT_FS_16K, INT_FS_FX, L_EXC_MEM, L_FRAME, L_FRAME16K, L_FRAME32K, L_INP_MEM, L_LOOK_16K,
    L_SUBFR, L_SUBFR16K, M, MODE2, NB_SUBFR, NORMAL, PIT16K_MAX, PPP_NELP_2K80, SPT_SHORTEN_SBNUM,
    SWB_BWE, TCX_10_CORE, TCX_20_CORE, WB_BWE,
};
use crate::evs::com::bitstream::{bit_alloc_idx, bit_alloc_idx_16khz};
use crate::evs::com::lsf_tools::lsf2lsp;
use crate::evs::com::lsp_conv_poly::lsp_convert_poly;
use crate::evs::com::math_op::i_mult2;
use crate::evs::com::tools::{copy, set16, set32};
use crate::evs::enc::gp_clip::init_gp_clip;
use crate::evs::enc::state::EncoderState;
use crate::evs::macros::{ns2sa, ns2sa_fx2};
use crate::evs::rom::{
    ACB_BITS_16KHZ_TBL, ACB_BITS_TBL, FCB_BITS_16KHZ_TBL, FCB_BITS_TBL, GAIN_BITS_16KHZ_TBL,
    GAIN_BITS_TBL, INNER_FRAME_TBL, SIN_SWITCH_16, SIN_SWITCH_32, SIN_SWITCH_48, SIN_SWITCH_8,
};
use crate::evs::rom::{GEWB_AVE_FX, TRWB2_AVE_FX, TRWB_AVE_FX};
use crate::itu::basic_ops::{add, sub};
use crate::itu::basic_ops::{l_deposit_h, l_negate, l_shr, shr};
use crate::itu::stl2009::l_mult0;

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

/// `table[index]`, 0 past the table (the bit allocation index of a rate the tables cover).
fn table_at(table: &[i16], index: i32) -> i16 {
    usize::try_from(index)
        .ok()
        .and_then(|index| table.get(index))
        .copied()
        .unwrap_or(0)
}

/// `core_switching_hq_prepare_enc_fx`: the preparation of the first HQ frame after an ACELP frame:
/// takes the bits of the ACELP switching frame (and of the bandwidth extension) off `num_bits`, puts
/// the transition window (the last samples of the ACELP frame) into the second half of
/// `wtda_audio` and resets the overlap memory. `audio` holds the frame at `audio_at`, with the
/// samples before it (the reference reads up to `N_ZERO_8 * delta` samples before the frame end).
pub fn core_switching_hq_prepare_enc(
    st: &mut EncoderState,
    num_bits: &mut i16,
    input_frame: i16,
    wtda_audio: &mut [i32],
    audio: &[i16],
    audio_at: usize,
) {
    let (delta, pt_cos): (i16, &[i16]) = match input_frame {
        L_FRAME8K => (1, &SIN_SWITCH_8),
        L_FRAME16K => (2, &SIN_SWITCH_16),
        L_FRAME32K => (4, &SIN_SWITCH_32),
        _ => (6, &SIN_SWITCH_48),
    };

    // set switching frame bit-rate
    let cbrate: i32;
    if sub(st.last_l_frame, L_FRAME) == 0 {
        cbrate = if st.core_brate > i32::from(ACELP_24K40) {
            i32::from(ACELP_24K40)
        } else {
            st.core_brate
        };

        // subtract ACELP switching frame bits
        if st.core_brate >= i32::from(ACELP_11K60) {
            *num_bits = sub(*num_bits, 1); // LP_FLAG bit
        }
        // pitch bits
        *num_bits = sub(
            *num_bits,
            table_at(&ACB_BITS_TBL, bit_alloc_idx(cbrate, GENERIC, 0, 0)),
        );
        // gain bits
        *num_bits = sub(
            *num_bits,
            table_at(&GAIN_BITS_TBL, bit_alloc_idx(cbrate, TRANSITION, 0, 0)),
        );
        // FCB bits
        *num_bits = sub(
            *num_bits,
            table_at(&FCB_BITS_TBL, bit_alloc_idx(cbrate, GENERIC, 0, 0)),
        );
    } else {
        // L_frame == L_FRAME16k
        cbrate = if st.core_brate <= i32::from(ACELP_8K00) {
            i32::from(ACELP_8K00)
        } else if st.core_brate <= i32::from(ACELP_14K80) {
            i32::from(ACELP_14K80)
        } else {
            st.core_brate.min(i32::from(ACELP_22K60))
        };

        // subtract ACELP switching frame bits
        if st.core_brate >= i32::from(ACELP_11K60) {
            *num_bits = sub(*num_bits, 1); // LP_FLAG bit
        }
        let index = bit_alloc_idx_16khz(cbrate, GENERIC, 0, 0);
        *num_bits = sub(*num_bits, table_at(&ACB_BITS_16KHZ_TBL, index)); // pitch bits
        *num_bits = sub(*num_bits, table_at(&GAIN_BITS_16KHZ_TBL, index)); // gain bits
        *num_bits = sub(*num_bits, table_at(&FCB_BITS_16KHZ_TBL, index)); // FCB bits
    }

    // subtract BWE bits
    let inner_frame = INNER_FRAME_TBL[(st.bwidth & 3) as usize];
    if !((sub(inner_frame, L_FRAME16K) == 0 && sub(st.last_l_frame, L_FRAME16K) == 0)
        || sub(inner_frame, L_FRAME8K) == 0)
    {
        *num_bits = sub(*num_bits, NOOFGAINBITS1 + AUDIODELAYBITS);
    }

    // Transition window at the encoder
    let n = i_mult2(N_ZERO_8, delta);
    let l_overlapp = i_mult2(SWITCH_OVERLAP_8K, delta);

    let half = shr(input_frame, 1);
    let tmp16 = sub(half, l_overlapp);
    // `wtda_audio[half + i] = -audio[n - i - 1]`; the index into `audio` starts at `n - 1` and
    // runs down past the start of the frame into the previous one.
    let sample = |i: i16| {
        let index = audio_at as isize + isize::from(n) - 1 - isize::from(i);
        usize::try_from(index)
            .ok()
            .and_then(|index| audio.get(index))
            .copied()
            .unwrap_or(0)
    };

    for i in 0..tmp16.max(0) {
        // Q +16 -1
        wtda_audio[(half + i) as usize] = l_negate(l_shr(l_deposit_h(sample(i)), 1));
    }

    // win=cos(): the window runs from `pt_cos[l_overlapp - 1]` down to `pt_cos[0]`
    for i in tmp16.max(0)..half {
        let k = (l_overlapp - 1 - (i - tmp16.max(0))) as usize;
        wtda_audio[(half + i) as usize] = l_negate(l_mult0(sample(i), pt_cos[k]));
    }

    // reset state of old_out if switching
    set16(&mut st.old_out, 0, L_FRAME32K);
}

/// `core_switching_post_enc_fx`: postprocessing for ACELP/HQ core switching. After an HQ frame
/// that follows an ACELP (or AMR-WB IO) frame the switching frame's ACELP part is coded; after an
/// ACELP frame the TBE memories are reset where the extension layer changes. `qshift` is the
/// reference's `Qshift` (the weighted speech shift), `q_new` the Q of the frame; the reference's
/// `Qsp` / `Qmus` output (the Q of the output synthesis) is not read by the encoder and is left
/// to the caller.
pub fn core_switching_post_enc(
    st: &mut EncoderState,
    old_inp_12k8: &[i16],
    old_inp_16k: &[i16],
    pitch: &[i16],
    voicing: &[i16],
    a: &[i16],
    qshift: i16,
    q_new: i16,
) -> Result<(), crate::CodecError> {
    use crate::evs::cnst::{
        ALLPASSSECTIONS_STEEP, FB_TBE, LPC_SHB_ORDER, L_SHB_LAHEAD, MODE1, SWB_TBE, WB_TBE,
    };
    use crate::evs::com::swb_tbe_com::{swb_tbe_reset, wb_tbe_extras_reset};
    use crate::evs::enc::acelp_core_switch_enc::acelp_core_switch_enc;
    use crate::evs::enc::swb_tbe_enc::fb_tbe_reset_enc;
    use crate::itu::basic_ops::l_sub;

    let t_op = [pitch[0], pitch[1], pitch[2]];

    if sub(st.core, HQ_CORE) == 0 {
        st.use_acelp_preq = 0;

        // core switching ==> CELP subframe encoding
        if sub(st.last_core, ACELP_CORE) == 0 || sub(st.last_core, AMR_WB_CORE) == 0 {
            let at12k8 = (L_INP_MEM - ns2sa_fx2(i32::from(INT_FS_FX), ACELP_LOOK_NS)) as usize;
            let at16k = (L_INP_MEM - ns2sa_fx2(i32::from(INT_FS_16K), ACELP_LOOK_NS)) as usize;
            acelp_core_switch_enc(
                st,
                old_inp_12k8,
                at12k8,
                old_inp_16k,
                at16k,
                &t_op,
                voicing,
                a,
                qshift,
                q_new,
            );
        }

        st.bwe_non_lin_prev_scale = 0;
        st.mem_deemph_old_syn = 0;
        return Ok(());
    }

    // reset SWB TBE buffers
    if sub(st.extl, WB_TBE) == 0 && sub(st.last_extl, WB_TBE) != 0 {
        wb_tbe_extras_reset(
            &mut st.mem_gen_sh_bexc_filt_down_wb2,
            &mut st.mem_gen_sh_bexc_filt_down_wb3,
        );
        if sub(st.last_extl, WB_BWE) != 0 {
            set16(&mut st.decim_state1, 0, 2 * ALLPASSSECTIONS_STEEP + 1);
            set16(&mut st.decim_state2, 0, 2 * ALLPASSSECTIONS_STEEP + 1);
        }
        set16(&mut st.state_syn_shbexc, 0, L_SHB_LAHEAD / 4);
        set16(&mut st.syn_overlap, 0, L_SHB_LAHEAD);
        set32(&mut st.mem_csfilt, 0, 2);
    }

    let swb_or_fb = sub(st.extl, SWB_TBE) == 0 || sub(st.extl, FB_TBE) == 0;
    if swb_or_fb
        && (sub(st.last_core, HQ_CORE) == 0
            || sub(st.l_frame, st.last_l_frame) != 0
            || (sub(st.last_extl, SWB_TBE) != 0 && sub(st.last_extl, FB_TBE) != 0))
    {
        set16(&mut st.state_ana_filt_shb, 0, 2 * ALLPASSSECTIONS_STEEP + 1);
        set16(&mut st.old_speech_shb, 0, L_LOOK_16K + L_SUBFR16K);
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
        set16(&mut st.dec_2_over_3_mem, 0, 12);
        set16(&mut st.dec_2_over_3_mem_lp, 0, 6);
    } else if swb_or_fb
        && (l_sub(st.last_total_brate, st.total_brate) != 0
            || sub(st.last_bwidth, st.bwidth) != 0
            || sub(st.last_codec_mode, MODE1) != 0
            || sub(st.rf_mode, st.rf_mode_last) != 0)
    {
        set16(&mut st.state_lpc_syn, 0, LPC_SHB_ORDER);
        set16(&mut st.state_syn_shbexc, 0, L_SHB_LAHEAD);
        set16(&mut st.mem_stp_swb, 0, LPC_SHB_ORDER);
        set16(&mut st.mem_zero_swb, 0, LPC_SHB_ORDER);
        st.gain_prec_swb = 16384; // Q14 = 1
    }

    if sub(st.extl, FB_TBE) == 0
        && (sub(st.last_extl, FB_TBE) != 0 || sub(st.l_frame, st.last_l_frame) != 0)
    {
        set16(&mut st.fb_state_lpc_syn, 0, LPC_SHB_ORDER);
        st.fb_tbe_demph = 0;
        fb_tbe_reset_enc(
            &mut st.elliptic_bpf_2_48k_mem,
            &mut st.prev_fb_energy,
            &mut st.elliptic_bpf_2_48k_mem_fx_q,
            &mut st.prev_fb_energy_fx_q,
        );
    }
    Ok(())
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

    #[test]
    fn an_acelp_frame_after_a_core_without_tbe_resets_nothing() {
        let mut st = Box::new(EncoderState::zeroed());
        st.core = ACELP_CORE;
        st.extl = WB_BWE;
        st.state_syn_shbexc = [5; 20];
        st.gain_prec_swb = 7;
        let silence = [0i16; 1];
        assert!(
            core_switching_post_enc(&mut st, &silence, &silence, &[0; 3], &[0; 3], &[], 0, 0)
                .is_ok()
        );
        assert_eq!(st.state_syn_shbexc, [5; 20]);
        assert_eq!(st.gain_prec_swb, 7);
    }

    #[test]
    fn the_first_swb_tbe_frame_resets_the_tbe_memories() {
        use crate::evs::cnst::SWB_TBE;
        let mut st = Box::new(EncoderState::zeroed());
        st.core = ACELP_CORE;
        st.last_core = HQ_CORE;
        st.extl = SWB_TBE;
        st.last_extl = SWB_TBE;
        st.state_syn_shbexc = [5; 20];
        st.gain_prec_swb = 7;
        let silence = [0i16; 1];
        assert!(
            core_switching_post_enc(&mut st, &silence, &silence, &[0; 3], &[0; 3], &[], 0, 0)
                .is_ok()
        );
        assert_eq!(st.state_syn_shbexc, [0; 20]);
        assert_eq!(st.gain_prec_swb, 16384);
    }

    #[test]
    fn an_hq_frame_clears_the_non_linearity_scale() {
        let mut st = Box::new(EncoderState::zeroed());
        st.core = HQ_CORE;
        st.last_core = HQ_CORE;
        st.bwe_non_lin_prev_scale = 99;
        st.mem_deemph_old_syn = 4;
        let silence = [0i16; 1];
        assert!(
            core_switching_post_enc(&mut st, &silence, &silence, &[0; 3], &[0; 3], &[], 0, 0)
                .is_ok()
        );
        assert_eq!((st.bwe_non_lin_prev_scale, st.mem_deemph_old_syn), (0, 0));
    }

    #[test]
    fn a_rate_change_inside_swb_tbe_resets_the_synthesis_memories_only() {
        use crate::evs::cnst::SWB_TBE;
        let mut st = Box::new(EncoderState::zeroed());
        st.core = ACELP_CORE;
        st.last_core = ACELP_CORE;
        st.extl = SWB_TBE;
        st.last_extl = SWB_TBE;
        st.last_total_brate = 13200;
        st.total_brate = 16400;
        st.state_lpc_syn = [3; 10];
        st.state_syn_shbexc = [5; 20];
        st.mem_zero_swb = [2; 10];
        st.gain_prec_swb = 7;
        st.dec_2_over_3_mem = [9; 12];
        let silence = [0i16; 1];
        assert!(
            core_switching_post_enc(&mut st, &silence, &silence, &[0; 3], &[0; 3], &[], 0, 0)
                .is_ok()
        );
        assert_eq!(st.state_lpc_syn, [0; 10]);
        assert_eq!(st.state_syn_shbexc, [0; 20]);
        assert_eq!(st.mem_zero_swb, [0; 10]);
        assert_eq!(st.gain_prec_swb, 16384);
        // the full reset of the first TBE frame was not taken
        assert_eq!(st.dec_2_over_3_mem, [9; 12]);
    }
}
