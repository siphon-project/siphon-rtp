//! TS 26.442 `lib_enc/evs_enc_fx.c`: the EVS primary mode encoder, one frame (TS 26.445 §5.2).
//!
//! MODE1 (ACELP and HQ core) at the rates whose whole chain is ported. A frame that would reach a
//! function of a later stage (MODE2/TCX, TBE, SWB BWE, DTX/CNG, SC-VBR, channel-aware) returns
//! [`CodecError::Unsupported`] naming the missing reference function; nothing is skipped silently.
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

use crate::evs::cnst::{
    ACELP_CORE, AMR_WB_CORE, BUF_DEC_RATE, DELAY_FIR_RESAMPL_NS, FRAME_NO_DATA, GENERIC, HQ_CORE,
    LP_CNG, L_FRAME16K, L_FRAME32K, L_FRAME48K, L_LOOK_16K, L_SUBFR16K, MAX_FRAME_COUNTER,
    MIN_ACT_CNG_UPD, MODE1, MODE2, NB_SUBFR16K, NL_BUFF_OFFSET, SID_2K40, SWB, WB_BWE,
};
use crate::evs::com::cldfb::cldfb_reset_memory;
use crate::evs::com::hp50::hp20;
use crate::evs::com::tools::{random, set16};
use crate::evs::enc::acelp_core_enc::{acelp_core_enc, AcelpCoreInput, AcelpCoreOutput};
use crate::evs::enc::core_enc_updt::core_encode_update;
use crate::evs::enc::core_switching_enc::{core_switching_post_enc, core_switching_pre_enc};
use crate::evs::enc::decision_matrix_enc::{signalling_enc, signalling_enc_rf};
use crate::evs::enc::hq_core_enc::hq_core_enc;
use crate::evs::enc::pre_proc::{pre_proc, PreProcFrame};
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::swb_bwe_enc::wb_bwe_enc;
use crate::evs::enc::swb_pre_proc::wb_pre_proc;
use crate::evs::enc::updt_enc::updt_io_switch_enc;
use crate::evs::macros::ns2sa_fx2;
use crate::itu::basic_ops::{add, l_sub, sub};
use crate::CodecError;

const RF_NELP: i16 = crate::evs::cnst::ACELP_MODE_MAX + 3;

const NEEDS_TBE: &str =
    "evs_enc_fx with a TBE or SWB/FB extension layer needs wb_tbe_enc_fx, swb_tbe_enc_fx, fb_tbe_enc_fx, swb_bwe_enc_fx and tbe_write_bitstream_fx";

/// The frame's scratch variables of `evs_enc_fx`, allocated once by the caller and reused.
pub struct EvsEncWorkspace {
    pre: PreProcFrame,
    bwe_exc_extended: [i32; (L_FRAME32K + NL_BUFF_OFFSET) as usize],
    voice_factors: [i16; NB_SUBFR16K as usize],
    old_syn_12k8_16k: [i16; L_FRAME16K as usize],
    pitch_buf: [i16; NB_SUBFR16K as usize],
    hb_speech: [i16; (L_FRAME16K / 4) as usize],
    hq_audio: [i16; (L_FRAME48K + 128) as usize],
}

impl EvsEncWorkspace {
    /// A zeroed workspace, on the heap (it is large).
    #[must_use]
    pub fn new() -> Box<Self> {
        Box::new(Self {
            pre: PreProcFrame::zeroed(),
            bwe_exc_extended: [0; (L_FRAME32K + NL_BUFF_OFFSET) as usize],
            voice_factors: [0; NB_SUBFR16K as usize],
            old_syn_12k8_16k: [0; L_FRAME16K as usize],
            pitch_buf: [0; NB_SUBFR16K as usize],
            hb_speech: [0; (L_FRAME16K / 4) as usize],
            hq_audio: [0; (L_FRAME48K + 128) as usize],
        })
    }
}

/// `evs_enc_fx`: encode one frame. `data[..n_samples]` is the input at the input sampling rate
/// (the rest of the frame is zero filled); the frame's indices are left in the state's list for
/// the bitstream writer.
///
/// # Errors
/// [`CodecError::Unsupported`] naming the reference function of a stage that is not ported (see
/// the module); `Malformed` for a state the reference would dereference a missing handle of.
pub fn evs_enc(
    st: &mut EncoderState,
    work: &mut EvsEncWorkspace,
    data: &[i16],
    n_samples: i16,
) -> Result<(), CodecError> {
    let input_frame = st.input_frame;

    // Initialization
    st.core = -1;
    st.extl = -1;
    st.core_brate = -1;
    st.input_bwidth = st.last_input_bwidth;
    st.bwidth = st.last_bwidth;
    st.bits_frame_core = 0;
    st.lp_cng_mode2 = 0;
    st.mdct_sw_enable = 0;
    st.mdct_sw = 0;
    let shift = st.old_wsp_shift;
    st.rate_switching_reset = 0;

    // set input samples buffer: get delay to synchronize ACELP and MDCT frame
    let delay = ns2sa_fx2(st.input_fs, DELAY_FIR_RESAMPL_NS);
    let source = st.input - delay as usize;
    st.input_buff.copy_within(
        source..source + (input_frame + delay) as usize,
        st.old_input_signal,
    );

    // convert 'short' input data
    let input_at = st.input;
    let n = n_samples.clamp(0, input_frame) as usize;
    st.input_buff[input_at..input_at + n].copy_from_slice(&data[..n]);
    st.input_buff[input_at + n..input_at + input_frame as usize].fill(0);

    // HP filtering
    hp20(
        &mut st.input_buff[input_at..],
        1,
        input_frame,
        &mut st.mem_hp20_in,
        st.input_fs,
    );

    // Updates in case of AMR-WB IO mode -> EVS primary mode switching
    if sub(st.last_core, AMR_WB_CORE) == 0 {
        updt_io_switch_enc(st, input_frame);
        set16(&mut st.old_speech_shb, 0, L_LOOK_16K + L_SUBFR16K);
        if let Some(bank) = st.cldfb_ana_fx.as_deref_mut() {
            cldfb_reset_memory(bank);
        }
        if let Some(bank) = st.cldfb_syn_fx.as_deref_mut() {
            cldfb_reset_memory(bank);
        }
    }

    // Pre-processing
    work.pre.shift = shift;
    pre_proc(st, &mut work.pre)?;
    st.sharp_flag = work.pre.sharp_flag;
    let coder_type = work.pre.coder_type;

    if sub(st.mdct_sw, MODE2) == 0 || sub(st.codec_mode, MODE1) != 0 {
        return Err(CodecError::Unsupported(
            "evs_enc_fx MODE2 frames need enc_acelp_tcx_main, the MODE2 frame header and getIgfPresent",
        ));
    }

    // Write signalling info into the bitstream
    signalling_enc(st, coder_type, work.pre.sharp_flag)?;

    // Preprocessing (preparing) for ACELP/HQ core switching
    core_switching_pre_enc(
        st,
        Some(&work.pre.old_inp_12k8),
        Some(&work.pre.old_inp_16k),
    );

    if sub(st.core, ACELP_CORE) == 0 {
        let pre = &mut work.pre;
        let (inp, inp_at) = if pre.inp_is_16k {
            (&pre.old_inp_16k[..], pre.inp_at)
        } else {
            (&pre.old_inp_12k8[..], pre.inp_at)
        };
        let input = AcelpCoreInput {
            inp,
            inp_at,
            vad_flag: pre.vad_flag,
            pitch: &pre.pitch,
            voicing: &pre.voicing,
            eps_p_h: &pre.eps_p_h,
            eps_p_l: &pre.eps_p_l,
            coder_type: pre.coder_type,
            sharp_flag: pre.sharp_flag,
            vad_hover_flag: pre.vad_hover_flag,
            gsc_attack_flag: pre.attack_flag,
            q_new: pre.q_new,
            shift: pre.shift,
        };
        let mut output = AcelpCoreOutput {
            bwe_exc_extended: &mut work.bwe_exc_extended,
            voice_factors: &mut work.voice_factors,
            old_syn_12k8_16k: &mut work.old_syn_12k8_16k,
            pitch_buf: &mut work.pitch_buf,
        };
        let (mut a, mut aw) = (pre.a, pre.aw);
        let (mut lsp_new, mut lsp_mid) = (pre.lsp_new, pre.lsp_mid);
        acelp_core_enc(
            st,
            &input,
            &mut a,
            &mut aw,
            &mut lsp_new,
            &mut lsp_mid,
            &mut output,
        )?;
        pre.a = a;
        pre.aw = aw;
        pre.lsp_new = lsp_new;
        pre.lsp_mid = lsp_mid;
    }

    // HQ core encoding
    if sub(st.core, HQ_CORE) == 0 {
        let total = (input_frame + delay) as usize;
        work.hq_audio[..total].copy_from_slice(&st.input_buff[source..source + total]);
        hq_core_enc(
            st,
            &work.hq_audio[..total],
            input_frame,
            work.pre.hq_core_type,
            work.pre.voicing_flag,
        )?;
    }

    // Postprocessing for ACELP/HQ core switching
    let q_new = work.pre.q_new;
    core_switching_post_enc(
        st,
        &work.pre.old_inp_12k8,
        &work.pre.old_inp_16k,
        &work.pre.pitch,
        &work.pre.voicing,
        &work.pre.a,
        shift,
        q_new,
    )?;

    // WB BWE encoding
    if st.input_fs >= 16000 && sub(st.bwidth, SWB) < 0 {
        // Common pre-processing for WB TBE and WB BWE
        wb_pre_proc(st, &work.pre.new_inp_resamp16k, &mut work.hb_speech);
    }
    if sub(st.extl, WB_BWE) == 0 {
        wb_bwe_enc(st, &work.pre.new_inp_resamp16k, coder_type);
    } else if st.extl != -1 {
        return Err(CodecError::Unsupported(NEEDS_TBE));
    }
    if st.input_fs >= 32000 {
        return Err(CodecError::Unsupported(
            "evs_enc_fx with a 32 kHz or wider input needs swb_pre_proc_fx",
        ));
    }

    // Channel-aware mode - write signaling information into the bit-stream
    signalling_enc_rf(st)?;

    evs_enc_updates(st, work.pre.etot, q_new, coder_type);
    Ok(())
}

/// The updates at the end of `evs_enc_fx` (MODE1).
fn evs_enc_updates(st: &mut EncoderState, etot: i16, q_new: i16, coder_type: i16) {
    st.last_sr_core = st.sr_core;
    st.last_codec_mode = st.codec_mode;
    st.last_l_frame = st.l_frame;
    st.last_core = st.core;

    st.last_total_brate = st.total_brate;
    st.last_core_brate = st.core_brate;
    st.last_extl = st.extl;
    st.last_input_bwidth = st.input_bwidth;
    st.last_bwidth = st.bwidth;
    st.etot_last = etot;
    st.last_coder_type_raw = st.coder_type_raw;

    st.prev_q_new = q_new;

    if l_sub(st.core_brate, i32::from(SID_2K40)) > 0 {
        st.last_active_brate = st.total_brate;
    }
    st.prev_coder_type = if sub(st.core, HQ_CORE) == 0 {
        // in the HQ core, coder_type is not used so it could have been set to anything
        GENERIC
    } else {
        coder_type
    };

    if l_sub(st.core_brate, i32::from(SID_2K40)) > 0 && sub(st.first_cng, 1) == 0 {
        if sub(st.act_cnt, BUF_DEC_RATE) >= 0 {
            st.act_cnt = 0;
        }
        st.act_cnt = add(st.act_cnt, 1);
        if sub(st.act_cnt, BUF_DEC_RATE) == 0 && st.ho_hist_size > 0 {
            st.ho_hist_size = sub(st.ho_hist_size, 1);
        }
        st.act_cnt2 = add(st.act_cnt2, 1);
        if sub(st.act_cnt2, MIN_ACT_CNG_UPD) >= 0 {
            st.act_cnt2 = MIN_ACT_CNG_UPD;
        }
    }

    if l_sub(st.core_brate, i32::from(SID_2K40)) <= 0
        && st.first_cng == 0
        && sub(st.cng_type, LP_CNG) == 0
    {
        st.first_cng = 1;
    }

    // Increase the counter of initialization frames, limit the max number of init. frames
    if sub(st.ini_frame, MAX_FRAME_COUNTER) < 0 {
        st.ini_frame = add(st.ini_frame, 1);
    }

    // synchronisation of CNG seeds
    if l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) != 0
        && l_sub(st.core_brate, i32::from(SID_2K40)) != 0
    {
        random(&mut st.cng_seed);
        random(&mut st.cng_ener_seed);
    }

    // update FER clas
    st.last_clas = st.clas;

    core_encode_update(st);
    if sub(st.mdct_sw, MODE1) == 0 {
        st.codec_mode = MODE1;
    }
    if st.lp_cng_mode2 != 0 {
        st.codec_mode = MODE2;
    }

    if sub(st.rf_mode, 1) == 0 {
        st.last_nelp_mode = i16::from(sub(st.rf_frame_type, RF_NELP) == 0);
    }

    // RF mode updates
    st.rf_mode_last = st.rf_mode;
    if sub(st.opt_rf_on, 1) == 0 {
        st.l_frame = crate::evs::cnst::L_FRAME;
        st.rf_mode = 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::ACELP_CORE;

    fn state() -> Box<EncoderState> {
        Box::new(EncoderState::zeroed())
    }

    #[test]
    fn the_end_of_frame_updates_remember_the_frame_and_count_it() {
        let mut st = state();
        st.core = HQ_CORE;
        st.core_brate = 8000;
        st.total_brate = 8000;
        st.codec_mode = MODE1;
        st.l_frame = 256;
        st.input_bwidth = WB_BWE;
        evs_enc_updates(&mut st, 123, 7, 5);
        assert_eq!(st.last_core, HQ_CORE);
        assert_eq!(st.last_total_brate, 8000);
        assert_eq!(st.last_active_brate, 8000);
        assert_eq!(st.last_l_frame, 256);
        assert_eq!((st.etot_last, st.prev_q_new), (123, 7));
        // in the HQ core the coder type is not used
        assert_eq!(st.prev_coder_type, GENERIC);
        assert_eq!(st.ini_frame, 1);
        assert_eq!(st.codec_mode, MODE1);
    }

    #[test]
    fn an_acelp_frame_keeps_its_coder_type_for_the_next_one() {
        let mut st = state();
        st.core = ACELP_CORE;
        st.core_brate = 7200;
        evs_enc_updates(&mut st, 0, 0, 3);
        assert_eq!(st.prev_coder_type, 3);
    }

    #[test]
    fn the_initialisation_frame_counter_stops_at_its_limit() {
        let mut st = state();
        st.core_brate = 7200;
        st.ini_frame = MAX_FRAME_COUNTER;
        evs_enc_updates(&mut st, 0, 0, 0);
        assert_eq!(st.ini_frame, MAX_FRAME_COUNTER);
    }

    #[test]
    fn the_cng_seeds_advance_in_an_active_frame_only() {
        let mut st = state();
        st.core_brate = 7200;
        st.cng_seed = 21845;
        evs_enc_updates(&mut st, 0, 0, 0);
        assert_ne!(st.cng_seed, 21845);
        let mut st = state();
        st.core_brate = i32::from(SID_2K40);
        st.cng_seed = 21845;
        evs_enc_updates(&mut st, 0, 0, 0);
        assert_eq!(st.cng_seed, 21845);
    }

    #[test]
    fn the_workspace_starts_zeroed() {
        let work = EvsEncWorkspace::new();
        assert!(work.pitch_buf.iter().all(|&value| value == 0));
        assert!(work.bwe_exc_extended.iter().all(|&value| value == 0));
    }
}
