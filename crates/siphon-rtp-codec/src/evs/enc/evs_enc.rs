//! TS 26.442 `lib_enc/evs_enc_fx.c`: the EVS primary mode encoder, one frame (TS 26.445 §5.2).
//!
//! MODE1 (ACELP and HQ core) and MODE2 (ACELP, TCX20 and TCX10 cores) at the rates whose whole chain
//! is ported, with SC-VBR. A frame that would reach a function of a later stage (channel-aware)
//! returns [`CodecError::Unsupported`] naming the missing reference function; nothing is skipped
//! silently.
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

use crate::evs::cnst::{
    ACELP_24K40, ACELP_CORE, AMR_WB_CORE, BITS_TEC, BITS_TFA, BUF_DEC_RATE, DELAY_FIR_RESAMPL_NS,
    FB, FB_BWE, FB_BWE_HIGHRATE, FB_TBE, FB_TBE_1K8, FD_CNG, FRAME_NO_DATA, FRAME_SIZE_NB, GAMMA1,
    GAMMA16K, GENERIC, HQ_96K, HQ_CORE, IGF_BWE, INACTIVE, LOW_RATE_HQ_CORE, LP_CNG,
    LRMDCT_CROSSOVER_POINT, L_FRAME, L_FRAME16K, L_FRAME32K, L_FRAME48K, L_INP_MEM, L_LOOK_16K,
    L_SUBFR16K, M, MAX_FRAME_COUNTER, MIN_ACT_CNG_UPD, MODE1, MODE2, NB, NB_SUBFR16K,
    NL_BUFF_OFFSET, NORMAL_HQ_CORE, PREEMPH_FAC, PREEMPH_FAC_16K, SID_2K40, SWB, SWB_BWE,
    SWB_BWE_HIGHRATE, SWB_TBE, SWB_TBE_1K6, UNVOICED, WB, WB_BWE, WB_TBE, WB_TBE_0K35,
};
use crate::evs::com::bitstream::push_next_indice;
use crate::evs::com::cldfb::cldfb_reset_memory;
use crate::evs::com::core_com_config::{get_core_samplerate_mode2, get_igf_present};
use crate::evs::com::hp50::hp20;
use crate::evs::com::swb_tbe_com::get_tbe_bits;
use crate::evs::com::tec_com::{set_tec_tfa_code, tec_enc_tbe};
use crate::evs::com::tools::{random, set16};
use crate::evs::com::weight_a::weight_a_subfr;
use crate::evs::enc::acelp_core_enc::{acelp_core_enc, AcelpCoreInput, AcelpCoreOutput};
use crate::evs::enc::cng_enc::swb_cng_enc;
use crate::evs::enc::core_enc_updt::core_encode_update;
use crate::evs::enc::core_switching_enc::{core_switching_post_enc, core_switching_pre_enc};
use crate::evs::enc::decision_matrix_enc::{signalling_enc, signalling_enc_rf};
use crate::evs::enc::enc_acelp_tcx_main::{enc_acelp_tcx_main, AcelpTcxMainInput};
use crate::evs::enc::hq_core_enc::hq_core_enc;
use crate::evs::enc::pre_proc::{pre_proc, PreProcFrame};
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::swb_bwe_enc::{swb_bwe_enc, wb_bwe_enc};
use crate::evs::enc::swb_bwe_enc_hr::swb_bwe_enc_hr;
use crate::evs::enc::swb_pre_proc::{swb_pre_proc, wb_pre_proc};
use crate::evs::enc::swb_tbe_enc::{fb_tbe_enc, swb_tbe_enc, tbe_write_bitstream, wb_tbe_enc};
use crate::evs::enc::tfa_enc::tfa_enc_tbe;
use crate::evs::enc::updt_enc::updt_io_switch_enc;
use crate::evs::macros::ns2sa_fx2;
use crate::evs::rom::FRAMESIZECONFIG;
use crate::itu::basic_ops::{add, extract_l, l_shr, l_sub, shl, shr, sub};
use crate::itu::stl2009::{l_mult0, mpy_32_16_ss};
use crate::CodecError;

/// `FRAME_0` of the frame size enum (lib_com/stat_com.h).
const FRAME_0: i16 = 0;
/// `FRAME_2_4` of the frame size enum (lib_com/stat_com.h).
const FRAME_2_4: i16 = 48;

const RF_NELP: i16 = crate::evs::cnst::ACELP_MODE_MAX + 3;

/// The frame's scratch variables of `evs_enc_fx`, allocated once by the caller and reused.
pub struct EvsEncWorkspace {
    pre: PreProcFrame,
    bwe_exc_extended: [i32; (L_FRAME32K + NL_BUFF_OFFSET) as usize],
    voice_factors: [i16; NB_SUBFR16K as usize],
    old_syn_12k8_16k: [i16; L_FRAME16K as usize],
    pitch_buf: [i16; NB_SUBFR16K as usize],
    hb_speech: [i16; (L_FRAME16K / 4) as usize],
    hq_audio: [i16; (L_FRAME48K + 128) as usize],
    input_copy: [i16; L_FRAME48K as usize],
    new_swb_speech: [i16; L_FRAME48K as usize],
    shb_speech: [i16; L_FRAME16K as usize],
    fb_exc: [i16; L_FRAME16K as usize],
    /// `unbits`: the unused bits the ACELP coders above 24.4 kbit/s leave, for the high rate BWE.
    unbits: i16,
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
            input_copy: [0; L_FRAME48K as usize],
            new_swb_speech: [0; L_FRAME48K as usize],
            shb_speech: [0; L_FRAME16K as usize],
            fb_exc: [0; L_FRAME16K as usize],
            unbits: 0,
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
    work.unbits = 0;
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
    // pre_proc_fx updates the shift through its pointer argument
    let shift = work.pre.shift;

    if sub(st.mdct_sw, MODE2) == 0 {
        mode2_to_hq_switch(st, &mut work.pre)?;
    }

    let mut coder_type = coder_type;
    if sub(st.codec_mode, MODE1) == 0 {
        encode_mode1_core(st, work, coder_type, shift, delay, source)?;
    } else {
        // MODE2: a native MODE2 frame, or a MODE1 frame switched to TCX20
        coder_type = encode_mode2_core(st, work, coder_type, shift)?;
    }

    encode_extension_layers(st, work, coder_type)?;

    // Channel-aware mode - write signaling information into the bit-stream
    signalling_enc_rf(st)?;

    // `core_encode_twodiv` may have changed the scaling
    evs_enc_updates(st, work.pre.etot, work.pre.q_new, coder_type);
    Ok(())
}

/// MODE1 core encoding: the signalling, the core switching preparation, the ACELP or HQ core and
/// the core switching post-processing.
fn encode_mode1_core(
    st: &mut EncoderState,
    work: &mut EvsEncWorkspace,
    coder_type: i16,
    shift: i16,
    delay: i16,
    source: usize,
) -> Result<(), CodecError> {
    let input_frame = st.input_frame;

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
            unbits: &mut work.unbits,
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
    core_switching_post_enc(
        st,
        &work.pre.old_inp_12k8,
        &work.pre.old_inp_16k,
        &work.pre.pitch,
        &work.pre.voicing,
        &work.pre.a,
        shift,
        work.pre.q_new,
    )
}

/// `initFrameHeader_loc`: initialize the MODE2 frame header (frame size index and bits).
fn init_frame_header(st: &mut EncoderState) -> Result<(), CodecError> {
    if l_sub(st.core_brate, i32::from(SID_2K40)) == 0 {
        // Get size of frame
        st.bits_frame = FRAME_2_4;
        // 1 bit for SID on/off + 3 bits for bandwith in case of SID.
        st.bits_frame_core = add(st.bits_frame_core, FRAME_2_4 - 4);
        st.frame_size_index = 2;
    } else if l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) == 0 {
        st.bits_frame = FRAME_0;
        st.bits_frame_core = add(st.bits_frame_core, st.bits_frame);
        st.frame_size_index = 0;
    } else {
        for (n, config) in FRAMESIZECONFIG
            .iter()
            .enumerate()
            .take(FRAME_SIZE_NB as usize)
        {
            if sub(config.frame_bits, st.bits_frame_nominal) == 0 {
                st.frame_size_index = n as i16;
                st.bits_frame = config.frame_bits;
                st.bits_frame_core = config.frame_net_bits;
                break;
            }
        }
    }
    Ok(())
}

/// `writeFrameHeader_loc`: write the MODE2 frame header (the bandwidth, the SID type flag and the
/// reserved bits).
fn write_frame_header(st: &mut EncoderState) -> Result<(), CodecError> {
    if l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) != 0 {
        let config = FRAMESIZECONFIG
            .get(usize::try_from(st.frame_size_index).unwrap_or(usize::MAX))
            .ok_or(CodecError::Malformed("frame size index out of range"))?;
        // SID flag at 2.4kbps
        if l_sub(st.core_brate, i32::from(SID_2K40)) == 0 {
            if sub(st.cng_type, FD_CNG) == 0 {
                // write SID/CNG type flag
                push_next_indice(st, 1, 1);

                // write bandwidth mode
                let bwidth = st.bwidth as u16;
                push_next_indice(st, bwidth, 2);

                // write L_frame
                if sub(st.l_frame, L_FRAME) == 0 {
                    push_next_indice(st, 0, 1);
                } else {
                    push_next_indice(st, 1, 1);
                }
            }
        } else if st.rf_mode == 0 {
            // active frames
            let value = sub(st.bwidth, i16::from(config.bandwidth_min)) as u16;
            push_next_indice(st, value, i16::from(config.bandwidth_bits));
        }

        // Write reserved bit
        if config.reserved_bits != 0 && st.rf_mode == 0 {
            push_next_indice(st, 0, i16::from(config.reserved_bits));
        }
    }
    Ok(())
}

/// `evs_enc_fx` for a MODE2 frame that goes to the HQ core (`mdct_sw == MODE2`): the frame header
/// is written the MODE2 way and the core configuration of the HQ core is set up.
fn mode2_to_hq_switch(st: &mut EncoderState, pre: &mut PreProcFrame) -> Result<(), CodecError> {
    let (l_tmp, _lsb) = mpy_32_16_ss(st.total_brate, 5243); // 5243 is 1/50 in Q18. (0+18-15=3)
    st.bits_frame_nominal = extract_l(l_shr(l_tmp, 3)); // Q0

    init_frame_header(st)?;
    write_frame_header(st)?;

    if (l_sub(st.total_brate, i32::from(ACELP_24K40)) > 0 && l_sub(st.total_brate, HQ_96K) < 0)
        || (l_sub(st.total_brate, i32::from(ACELP_24K40)) == 0 && sub(st.bwidth, WB) >= 0)
    {
        st.l_frame = L_FRAME16K;
        st.gamma = GAMMA16K;
        st.preemph_fac = PREEMPH_FAC_16K;

        weight_a_subfr(NB_SUBFR16K, &pre.a, &mut pre.aw, GAMMA16K, M);
        if sub(st.last_l_frame, L_FRAME) == 0 && st.ini_frame != 0 {
            // this is just an approximation, but it is sufficient
            st.lspold_enc = st.lsp_old1;
        }
    } else {
        st.l_frame = L_FRAME;
        st.gamma = GAMMA1;
        st.preemph_fac = PREEMPH_FAC;
    }

    st.sr_core = l_mult0(50, st.l_frame);
    st.core_brate = st.total_brate;

    st.igf = 0;
    pre.hq_core_type = NORMAL_HQ_CORE;
    if (sub(st.bwidth, SWB) == 0 || sub(st.bwidth, WB) == 0)
        && l_sub(st.total_brate, i32::from(LRMDCT_CROSSOVER_POINT)) <= 0
    {
        // note that FB (bit-rate >= 24400bps) is always coded with NORMAL_HQ_CORE
        pre.hq_core_type = LOW_RATE_HQ_CORE;
    } else if sub(st.bwidth, NB) == 0 {
        pre.hq_core_type = LOW_RATE_HQ_CORE;
    }
    Ok(())
}

/// `configure_core_coder_loc`: configuration of the core coder (the IGF flag and the core bit
/// rate); returns the coder type.
fn configure_core_coder(
    st: &mut EncoderState,
    coder_type: i16,
    local_vad: i16,
) -> Result<i16, CodecError> {
    let mut coder_type = coder_type;
    init_frame_header(st)?;

    if l_sub(st.core_brate, i32::from(SID_2K40)) != 0
        && l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) != 0
    {
        if st.tcxonly != 0 {
            coder_type = GENERIC;
        }

        st.tcx_cfg.coder_type = coder_type;

        if st.tcxonly == 0 && local_vad == 0 && sub(st.tcx_cfg.coder_type, GENERIC) == 0 {
            st.tcx_cfg.coder_type = UNVOICED;
        }
    }

    st.igf = i16::from(get_igf_present(st.total_brate, st.bwidth, st.rf_mode));

    if l_sub(st.core_brate, i32::from(SID_2K40)) != 0
        && l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) != 0
    {
        st.core_brate = st.total_brate;
    }
    Ok(coder_type)
}

/// MODE2 core encoding of a MODE1 frame switched to TCX20 (`mdct_sw == MODE1`): the core coder
/// configuration, `enc_acelp_tcx_main`, the bandwidth extension layer interface and the padding
/// bits. Returns the coder type (`-1` for an IGF frame).
fn encode_mode2_core(
    st: &mut EncoderState,
    work: &mut EvsEncWorkspace,
    coder_type: i16,
    shift: i16,
) -> Result<i16, CodecError> {
    let mut coder_type = configure_core_coder(st, coder_type, work.pre.local_vad)?;

    // The MODE2 frame header is written for native MODE2 frames only
    if sub(st.mdct_sw, MODE1) != 0 {
        write_frame_header(st)?;
    }

    // Call main encoding function
    let pre = &mut work.pre;
    let mut main_input = AcelpTcxMainInput {
        new_samples: &pre.old_inp_16k[L_INP_MEM as usize..],
        coder_type,
        pitch: &pre.pitch,
        voicing: &pre.voicing,
        aw: &mut pre.aw,
        lsp_new: &pre.lsp_new,
        lsp_mid: &pre.lsp_mid,
        bwe_exc_extended: &mut work.bwe_exc_extended,
        voice_factors: &mut work.voice_factors,
        pitch_buf: &mut work.pitch_buf,
        vad_hover_flag: pre.vad_hover_flag,
        vad_flag_dtx: pre.vad_flag,
        q_new: pre.q_new,
        shift,
    };
    enc_acelp_tcx_main(st, &mut main_input)?;
    // `core_encode_twodiv` updates the scalings through its pointers
    let (q_new, shift) = (main_input.q_new, main_input.shift);
    pre.q_new = q_new;
    pre.shift = shift;

    // Postprocessing for codec switching: TBE interface
    if st.igf != 0 && l_sub(st.core_brate, i32::from(SID_2K40)) > 0 {
        if sub(st.core, ACELP_CORE) == 0 {
            match st.bwidth {
                WB => {
                    st.extl = WB_TBE;
                    st.extl_brate = i32::from(WB_TBE_0K35);
                }
                SWB => {
                    st.extl = SWB_TBE;
                    st.extl_brate = i32::from(SWB_TBE_1K6);
                }
                FB => {
                    st.extl = FB_TBE;
                    st.extl_brate = i32::from(FB_TBE_1K8);
                }
                _ => {}
            }
        } else {
            coder_type = -1;
            st.extl = IGF_BWE;
            st.extl_brate = 0;
        }

        st.core_brate = l_sub(st.total_brate, st.extl_brate);

        if sub(st.tec_tfa, 1) == 0 {
            st.core_brate = l_sub(st.core_brate, i32::from(BITS_TEC));
            st.core_brate = l_sub(st.core_brate, i32::from(BITS_TFA));
        }
    }

    // Complete Bitstream Writing
    let pad_bits = if st.igf != 0
        && sub(st.core, ACELP_CORE) == 0
        && l_sub(st.core_brate, i32::from(SID_2K40)) > 0
    {
        let tmp = add(
            get_tbe_bits(st.total_brate, st.bwidth, st.rf_mode),
            sub(st.rf_target_bits_write, st.rf_mode),
        );
        sub(
            sub(shl(shr(add(st.bits_frame, 7), 3), 3), st.nb_bits_tot),
            tmp,
        )
    } else {
        let tmp = sub(st.rf_target_bits_write, st.rf_mode);
        sub(
            shl(shr(add(st.bits_frame, 7), 3), 3),
            add(st.nb_bits_tot, tmp),
        )
    };

    for _ in 0..pad_bits.max(0) {
        push_next_indice(st, 0, 1);
    }
    Ok(coder_type)
}

/// WB / SWB bandwidth extension layers (TBE, BWE) of the frame, as `evs_enc_fx` runs them after
/// the core.
fn encode_extension_layers(
    st: &mut EncoderState,
    work: &mut EvsEncWorkspace,
    coder_type: i16,
) -> Result<(), CodecError> {
    let q_new = work.pre.q_new;
    let mut q_shb_spch: i16 = 0;
    let mut q_fb_exc: i16 = 0;

    // WB TBE encoding, WB BWE encoding
    if st.input_fs >= 16000 && sub(st.bwidth, SWB) < 0 {
        // Common pre-processing for WB TBE and WB BWE
        wb_pre_proc(st, &work.pre.new_inp_resamp16k, &mut work.hb_speech);
    }

    if sub(st.extl, WB_TBE) == 0 {
        wb_tbe_enc(
            st,
            coder_type,
            &work.hb_speech,
            &work.bwe_exc_extended,
            q_new,
            &work.voice_factors,
            &work.pitch_buf,
            &work.pre.voicing,
        );
        if sub(st.codec_mode, MODE2) == 0 {
            tbe_write_bitstream(st);
        }
    } else if sub(st.extl, WB_BWE) == 0 {
        wb_bwe_enc(st, &work.pre.new_inp_resamp16k, coder_type);
    }

    // SWB(FB) TBE encoding, SWB BWE encoding
    if st.opt_sc_vbr == 0 && st.input_fs >= 32000 {
        // Common pre-processing for SWB(FB) TBE and SWB BWE
        let input_frame = st.input_frame as usize;
        work.input_copy[..input_frame]
            .copy_from_slice(&st.input_buff[st.input..st.input + input_frame]);
        swb_pre_proc(
            st,
            &work.input_copy[..input_frame],
            &mut work.new_swb_speech,
            &mut work.shb_speech,
            &mut q_shb_spch,
            &work.pre.real_buffer,
            &work.pre.imag_buffer,
            &work.pre.cldfb_scale,
        );
    } else if st.input_fs >= 32000 {
        set16(&mut st.old_speech_shb, 0, L_LOOK_16K + L_SUBFR16K);
        work.shb_speech.fill(0);
    }

    // SWB TBE encoder
    if sub(st.extl, SWB_TBE) == 0
        || sub(st.extl, FB_TBE) == 0
        || (st.igf != 0 && sub(st.core, ACELP_CORE) == 0 && sub(st.extl, WB_TBE) != 0)
    {
        if l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) != 0
            && l_sub(st.core_brate, i32::from(SID_2K40)) != 0
        {
            swb_tbe_enc(
                st,
                coder_type,
                &work.shb_speech,
                &work.bwe_exc_extended,
                &work.voice_factors,
                &mut work.fb_exc,
                &mut q_fb_exc,
                q_new,
                q_shb_spch,
                &work.pre.voicing,
                &work.pitch_buf,
            );

            if sub(st.extl, FB_TBE) == 0 {
                // FB TBE encoder
                let input_frame = L_FRAME48K as usize;
                fb_tbe_enc(st, &work.input_copy[..input_frame], &work.fb_exc, q_fb_exc);
            }

            if sub(st.codec_mode, MODE2) == 0 {
                if sub(st.tec_tfa, 1) == 0 {
                    tec_enc_tbe(&mut st.tec_enc.corr_flag, &work.pre.voicing, coder_type);

                    if sub(coder_type, INACTIVE) == 0 {
                        st.tec_flag = 0;
                        st.tec_enc.corr_flag = 0;
                    }
                    st.tfa_flag = tfa_enc_tbe(
                        &st.tfa_enr,
                        st.last_core,
                        &work.pre.voicing,
                        &work.pitch_buf,
                        shl(q_shb_spch, 1),
                    );
                    set_tec_tfa_code(st.tec_enc.corr_flag, &mut st.tec_flag, &mut st.tfa_flag);
                } else {
                    st.tec_flag = 0;
                    st.tec_enc.corr_flag = 0;
                    st.tfa_flag = 0;
                }
                tbe_write_bitstream(st);
            }
        }
    } else if sub(st.extl, SWB_BWE) == 0 || sub(st.extl, FB_BWE) == 0 {
        // SWB BWE encoder
        swb_bwe_enc(
            st,
            &mut work.pre.old_inp_12k8,
            &mut work.pre.old_inp_16k,
            &work.old_syn_12k8_16k,
            &work.new_swb_speech,
            &work.shb_speech,
            coder_type,
            q_shb_spch,
            sub(q_new, 1),
        );
    } else if sub(st.extl, SWB_BWE_HIGHRATE) == 0 || sub(st.extl, FB_BWE_HIGHRATE) == 0 {
        // SWB HR BWE encoder
        let delay = ns2sa_fx2(st.input_fs, DELAY_FIR_RESAMPL_NS);
        let new_input_at = st.input - delay as usize;
        let (q_syn2, input_frame) = (st.q_syn2, st.input_frame);
        swb_bwe_enc_hr(
            st,
            new_input_at,
            q_syn2,
            input_frame,
            coder_type,
            work.unbits,
        );
    }

    // SWB DTX/CNG encoding
    if st.opt_dtx_on != 0 && sub(st.input_frame, L_FRAME32K) >= 0 {
        swb_cng_enc(st, &work.shb_speech, &work.old_syn_12k8_16k);
    }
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

    // Updates - MODE2
    if sub(st.mdct_sw, MODE2) == 0 {
        st.codec_mode = MODE2;
        st.sr_core = get_core_samplerate_mode2(st.total_brate, st.bwidth, st.rf_mode);
        let (l_tmp, _lsb) = mpy_32_16_ss(st.sr_core, 5243); // 5243 is 1/50 in Q18. (0+18-15=3)
        st.l_frame = extract_l(l_shr(l_tmp, 3)); // Q0
        if l_sub(st.sr_core, 12800) == 0 {
            st.preemph_fac = PREEMPH_FAC;
            st.gamma = GAMMA1;
        } else {
            st.preemph_fac = PREEMPH_FAC_16K;
            st.gamma = GAMMA16K;
        }
        st.igf = i16::from(get_igf_present(st.total_brate, st.bwidth, st.rf_mode));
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

    #[test]
    fn the_mode2_header_of_an_active_frame_is_the_bandwidth_then_the_reserved_bits() {
        for (index, config) in FRAMESIZECONFIG
            .iter()
            .enumerate()
            .take(FRAME_SIZE_NB as usize)
        {
            let mut st = state();
            st.core_brate = 16400;
            st.frame_size_index = index as i16;
            st.bwidth = i16::from(config.bandwidth_min) + 1;
            write_frame_header(&mut st).expect("header");
            let width = i16::from(config.bandwidth_bits);
            let reserved = i16::from(config.reserved_bits);
            assert_eq!(st.nb_bits_tot, width + reserved, "frame size {index}");
            if width > 0 {
                assert_eq!((st.ind_list[0].value, st.ind_list[0].nb_bits), (1, width));
            }
        }
    }

    #[test]
    fn the_mode2_header_of_an_fd_cng_sid_frame_is_the_type_flag_bandwidth_and_frame_length() {
        let mut st = state();
        st.core_brate = i32::from(SID_2K40);
        st.cng_type = FD_CNG;
        st.bwidth = 2;
        st.l_frame = crate::evs::cnst::L_FRAME16K;
        st.frame_size_index = 2;
        write_frame_header(&mut st).expect("header");
        let written: Vec<(u16, i16)> = st.ind_list[..3]
            .iter()
            .map(|i| (i.value, i.nb_bits))
            .collect();
        assert_eq!(&written[..], &[(1, 1), (2, 2), (1, 1)]);
    }

    #[test]
    fn a_no_data_frame_has_no_mode2_header() {
        let mut st = state();
        st.core_brate = i32::from(FRAME_NO_DATA);
        write_frame_header(&mut st).expect("header");
        assert_eq!(st.nb_bits_tot, 0);
    }
}
