//! TS 26.442 `lib_enc/acelp_core_enc_fx.c`: the ACELP core encoder of the primary mode
//! (TS 26.445 §5.2): the 12.8 kHz / 16 kHz internal sampling rate switching, the LSF quantisation,
//! the coding of the excitation by the coder of the frame type (unvoiced, transition, audio or
//! generic / voiced), the frame error concealment side information, the SHB excitation
//! non-linearity and the updates of the memories.
//!
//! The SC-VBR NELP and PPP frames are coded by `encod_nelp_fx` and `encod_ppp_fx`; a PPP frame that
//! cannot be coded by the prototype coder (`bump_up`) restores the LSF quantiser and synthesis
//! filter memories, quantises the LSFs again and is coded as a generic or voiced frame.

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::ENC;
use crate::evs::cnst::{
    ACELP_24K40, ACELP_32K, ACELP_8K00, AUDIO, FB_TBE, FRAME_NO_DATA, HQ_CORE, INACTIVE,
    IND_ES_PRED, IND_UNUSED, INT_FS_16K_FX, INT_FS_FX, LP_CNG, L_EXC, L_EXC_MEM, L_FRAME,
    L_FRAME16K, L_FRAME32K, L_SUBFR16K, L_SYN_MEM, M, MAX_32, MODE2, NB, NB_SUBFR16K,
    NL_BUFF_OFFSET, NUM_ENV_CNG, PIT16K_MAX, PPP_NELP_2K80, SID_2K40, STEP_SID_FX, SWB_TBE,
    TRANSITION, UNVOICED, WB, WB_TBE,
};
use crate::evs::com::bitstream::{bit_alloc_idx, push_indice, tc_subfr2idx};
use crate::evs::com::cng_exc::{cng_exc, cng_params_postupd, cng_params_upd};
use crate::evs::com::deemph::e_util_deemph2;
use crate::evs::com::fd_cng_com::fd_cng_exc;
use crate::evs::com::int_lsp::int_lsp4;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::lsf_tools::{lsf_syn_mem_restore, lsp2lsf, LsfSynMemBackupValues};
use crate::evs::com::lsp_conv_poly::lsp_convert_poly;
use crate::evs::com::residu::calc_residu;
use crate::evs::com::swb_bwe_com::save_old_syn;
use crate::evs::com::swb_tbe_com::non_linearity;
use crate::evs::com::syn_12k8::syn_12k8;
use crate::evs::com::syn_filt::synth_mem_updt2;
use crate::evs::com::tools::{copy, set16};
use crate::evs::com::weight_a::weight_a_subfr;
use crate::evs::enc::cng_enc::cng_enc;
use crate::evs::enc::dtx::dtx_hangover_control;
use crate::evs::enc::enc_gen_voic::encod_gen_voic;
use crate::evs::enc::enc_gen_voic_rf::reset_rf_indices;
use crate::evs::enc::enc_nelp::encod_nelp;
use crate::evs::enc::enc_ppp::encod_ppp;
use crate::evs::enc::enc_tran::encod_tran;
use crate::evs::enc::enc_uv::encod_unvoiced;
use crate::evs::enc::fd_cng_enc::{fd_cng_encode_sid, generate_comfort_noise_enc};
use crate::evs::enc::fec_enc::fec_encode;
use crate::evs::enc::gain_enc::es_pred_enc;
use crate::evs::enc::gs_enc::encod_audio;
use crate::evs::enc::lsf_enc::lsf_enc;
use crate::evs::enc::rst_enc::cng_reset_enc;
use crate::evs::enc::stat_noise_uv_enc::stat_noise_uv_enc;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::updt_enc::updt_enc;
use crate::evs::enc::vbr_average_rate::update_average_rate;
use crate::evs::rom::{ENR_ATT_FX, ES_PRED_BITS_TBL, GEWB_AVE_FX, RESERVED_BITS_TBL};
use crate::itu::basic_ops::{
    abs_s, add, extract_l, l_add, l_deposit_l, l_mac, l_shl, l_shr, norm_l, norm_s, round_word,
    shl, shr, sub,
};
use crate::itu::oper_32b::l_comp;
use crate::itu::stl2009::{l_mac0, l_mult0};
use crate::CodecError;

/// Length of the reference's local `old_bwe_exc` buffer, `(PIT16k_MAX + (L_FRAME16k + 1) +
/// L_SUBFR16k) * 2`.
const OLD_BWE_EXC_LENGTH: usize =
    (PIT16K_MAX as usize + (L_FRAME16K as usize + 1) + L_SUBFR16K as usize) * 2;
/// Index of the current frame in the BWE excitation buffer, `PIT16k_MAX * 2`.
const BWE_EXC_AT: usize = PIT16K_MAX as usize * 2;
/// Index of the current frame in the excitation buffer, `L_EXC_MEM`.
const EXC_AT: usize = L_EXC_MEM as usize;

/// The signals `acelp_core_enc_fx` reads: the output of the pre-processing. The reference's
/// `ener_fx` (the residual energy of the Levinson-Durbin recursion) is only read by the comfort
/// noise encoder, whose frames are refused (see [`acelp_core_enc`]), so it is not part of the
/// interface yet.
pub struct AcelpCoreInput<'a> {
    /// `inp_fx`: the input signal of the frame at the core's sampling rate, `inp[inp_at..]`, with
    /// `M` samples of history before it.
    pub inp: &'a [i16],
    /// Index of the reference's `inp_fx[0]` in `inp`.
    pub inp_at: usize,
    /// `vad_flag_fx`.
    pub vad_flag: i16,
    /// `pitch`: the three open-loop pitch values.
    pub pitch: &'a [i16],
    /// `voicing_fx`: the three open-loop pitch gains.
    pub voicing: &'a [i16],
    /// `epsP_h_fx`: LP prediction errors, high part (`M + 1` values).
    pub eps_p_h: &'a [i16],
    /// `epsP_l_fx`: LP prediction errors, low part (`M + 1` values).
    pub eps_p_l: &'a [i16],
    /// `coder_type_fx`.
    pub coder_type: i16,
    /// `sharpFlag_fx`: formant sharpening flag.
    pub sharp_flag: i16,
    /// `vad_hover_flag_fx`.
    pub vad_hover_flag: i16,
    /// `gsc_attack_flag_fx`: attack coded by the GSC.
    pub gsc_attack_flag: i16,
    /// `Q_new`.
    pub q_new: i16,
    /// `shift`.
    pub shift: i16,
}

/// The buffers `acelp_core_enc_fx` writes for the later stages of the frame (the SHB encoders and
/// the super-wideband BWE).
///
/// `unbits_fx` is the number of unused bits left by the coders above 24.4 kbit/s.
pub struct AcelpCoreOutput<'a> {
    /// `bwe_exc_extended_fx`: bandwidth extended excitation (`L_FRAME32k` values, unwritten with
    /// SC-VBR).
    pub bwe_exc_extended: &'a mut [i32],
    /// `voice_factors_fx`: voicing factor of each subframe.
    pub voice_factors: &'a mut [i16],
    /// `old_syn_12k8_16k_fx`: the intermediate synthesis at 12.8 kHz or 16 kHz used by the SWB BWE
    /// (`L_frame` values).
    pub old_syn_12k8_16k: &'a mut [i16],
    /// `pitch_buf_fx`: the floating pitch of each subframe.
    pub pitch_buf: &'a mut [i16],
    /// `unbits_fx`: the number of unused bits (the coders above 24.4 kbit/s add to it).
    pub unbits: &'a mut i16,
}

/// The frame coder the reference's dispatch picks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FrameCoder {
    Nelp,
    Unvoiced,
    Transition,
    Ppp,
    Audio,
    GenericVoiced,
}

/// The locals of `acelp_core_enc_fx` that the parts of the frame share.
struct CoreFrame {
    /// `old_exc_fx`: the excitation, `L_EXC_MEM` samples of history, then the frame.
    old_exc: [i16; L_EXC as usize],
    /// `lsf_new_fx`: the ISFs at the end of the frame.
    lsf_new: [i16; M as usize],
    /// `Aq_fx`: A(z) quantized for the subframes.
    aq: [i16; NB_SUBFR16K as usize * (M as usize + 1)],
    /// `syn_fx`: the synthesis.
    syn: [i16; L_FRAME16K as usize],
    /// `res_fx`: the residual.
    res: [i16; L_FRAME16K as usize],
    /// `exc2_fx`: the enhanced excitation.
    exc2: [i16; L_FRAME16K as usize],
    /// `old_bwe_exc_fx`: the excitation buffer of the SHB.
    old_bwe_exc: [i16; OLD_BWE_EXC_LENGTH],
    /// `Es_pred_fx`: the predicted scaled innovation energy.
    es_pred: i16,
    /// `tc_subfr_fx`: the TC sub-frame indication.
    tc_subfr: i16,
    /// `T_op_fx`: the open-loop pitch values in the domain of the core.
    t_op: [i16; 3],
    /// `coder_type_fx`: the coding type, which a PPP frame that is bumped up changes.
    coder_type: i16,
}

/// The coder `acelp_core_enc_fx` will use for the frame, from the state on entry.
fn select_frame_coder(st: &EncoderState, coder_type: i16) -> FrameCoder {
    if st.nelp_mode != 0 {
        FrameCoder::Nelp
    } else if sub(coder_type, UNVOICED) == 0 {
        FrameCoder::Unvoiced
    } else if sub(coder_type, TRANSITION) == 0 {
        FrameCoder::Transition
    } else if st.ppp_mode != 0 {
        FrameCoder::Ppp
    } else if sub(coder_type, AUDIO) == 0
        || (sub(coder_type, INACTIVE) == 0 && st.core_brate <= i32::from(ACELP_24K40))
    {
        FrameCoder::Audio
    } else {
        FrameCoder::GenericVoiced
    }
}

/// The value of a table of the reference at `index`, 0 for an index outside it (which the
/// reference's allocation rows never produce).
fn table_value(table: &[i16], index: i32) -> i16 {
    usize::try_from(index)
        .ok()
        .and_then(|index| table.get(index))
        .copied()
        .unwrap_or(0)
}

/// The open-loop pitch values in the 16 kHz domain: `T_op[0..2] = (short)(T_op * 1.25f + 0.5f)`,
/// `T_op[2] = T_op[1]`.
fn t_op_to_16khz(t_op: &mut [i16; 3]) {
    for value in &mut t_op[..2] {
        *value = round_word(l_mac(l_shl(i32::from(*value), 16), *value, 8192));
    }
    t_op[2] = t_op[1];
}

/// `acelp_core_enc_fx`: encode the frame with the ACELP core. `a` and `aw` (unquantised and
/// weighted `A(z)` of the subframes) and `lsp_new` / `lsp_mid` are updated when the internal
/// sampling rate switches (`a`, `aw`) and by the LSF quantiser (`lsp_new`, `lsp_mid`, quantised on
/// return). The reference's `mem` argument is always the encoder's own `LPDmem`, used through
/// `st`.
///
/// # Errors
/// What the coders of the excitation return ([`CodecError::Unsupported`] for the branches that
/// need functions of other parts of the encoder, `Malformed` for a state they cannot read).
///
/// `lsf_syn_mem_backup_fx` only serves the restore of the PPP bump-up, so the backup is only taken
/// for the frames PPP codes.
#[allow(clippy::too_many_arguments)]
pub fn acelp_core_enc(
    st: &mut EncoderState,
    input: &AcelpCoreInput<'_>,
    a: &mut [i16],
    aw: &mut [i16],
    lsp_new: &mut [i16],
    lsp_mid: &mut [i16],
    output: &mut AcelpCoreOutput<'_>,
) -> Result<(), CodecError> {
    let coder = select_frame_coder(st, input.coder_type);
    let comfort_noise_frame =
        st.core_brate == i32::from(SID_2K40) || st.core_brate == i32::from(FRAME_NO_DATA);

    let mut frame = CoreFrame {
        old_exc: [0; L_EXC as usize],
        lsf_new: [0; M as usize],
        aq: [0; NB_SUBFR16K as usize * (M as usize + 1)],
        syn: [0; L_FRAME16K as usize],
        res: [0; L_FRAME16K as usize],
        exc2: [0; L_FRAME16K as usize],
        old_bwe_exc: [0; OLD_BWE_EXC_LENGTH],
        es_pred: 0,
        tc_subfr: 0,
        t_op: [0; 3],
        coder_type: input.coder_type,
    };

    // Initialization
    frame.t_op.copy_from_slice(&input.pitch[..3]);

    // convert pitch values to 16kHz domain
    if sub(st.l_frame, L_FRAME16K) == 0 {
        t_op_to_16khz(&mut frame.t_op);
    }
    // pointer to excitation signal in the current frame
    frame.old_exc[..EXC_AT].copy_from_slice(&st.lp_dmem.old_exc);

    // pointer to BWE excitation signal in the current frame
    frame.old_bwe_exc[..BWE_EXC_AT].copy_from_slice(&st.old_bwe_exc);

    st.bpf_off = 0;
    if sub(st.last_core, HQ_CORE) == 0 || sub(st.last_codec_mode, MODE2) == 0 {
        // in case of HQ->ACELP switching, do not apply BPF
        st.bpf_off = 1;
        st.last_frame_ener = MAX_32;
    }

    // force safety-net LSFQ in the first frames after CNG segment
    if st.last_core_brate <= i32::from(SID_2K40) {
        st.nb_acelp_frames = 0;
    }
    st.nb_acelp_frames = add(st.nb_acelp_frames, 1);

    let int_fs = if sub(st.l_frame, L_FRAME) == 0 {
        INT_FS_FX
    } else {
        INT_FS_16K_FX
    };

    // channel-aware mode
    reset_rf_indices(st);

    // ACELP@12k8 / ACELP@16k switching
    if sub(st.last_l_frame, st.l_frame) != 0 && sub(st.last_core, HQ_CORE) != 0 {
        acelp_core_enc_rate_switching(st, &mut frame, a, aw, lsp_new, lsp_mid, int_fs);
    }

    if sub(st.last_bwidth, NB) == 0 && sub(st.bwidth, NB) != 0 && st.ini_frame != 0 {
        st.rate_switching_reset = 1;
    }

    if comfort_noise_frame {
        // Encoding of CNG frames
        acelp_core_enc_cng_frame(st, input, &mut frame, lsp_new, output)?;
    } else {
        // Encoding of all other frames
        acelp_core_enc_active_frame(st, input, &mut frame, coder, aw, lsp_new, lsp_mid, output)?;
    }

    // Write ACELP unused bits
    acelp_core_enc_unused_bits(st, frame.coder_type, frame.tc_subfr);

    // Apply non linearity in case of SWB TBE
    acelp_core_enc_non_linearity(st, input, &frame, output);

    // Updates
    let l_frame = st.l_frame;
    updt_enc(
        st,
        l_frame,
        frame.coder_type,
        &frame.old_exc,
        output.pitch_buf,
        frame.es_pred,
        &frame.aq,
        &frame.lsf_new,
        lsp_new,
        &frame.old_bwe_exc,
    );

    if st.opt_dtx_on != 0 && st.core_brate > i32::from(SID_2K40) {
        acelp_core_enc_update_cng_parameters(st, &frame, lsp_new, input.q_new);
    }

    // SC-VBR update of average data rate
    if sub(input.vad_flag, 1) == 0 {
        update_average_rate(st);
    }

    Ok(())
}

/// The "update CNG parameters in active frames" tail of `acelp_core_enc_fx`: the hangover ring of
/// the LSPs and excitation energies, the 16 kHz LSP flag of the frame and the DTX hangover
/// control.
fn acelp_core_enc_update_cng_parameters(
    st: &mut EncoderState,
    frame: &CoreFrame,
    lsp_new: &[i16],
    q_new: i16,
) {
    cng_params_upd(
        lsp_new,
        &frame.old_exc[EXC_AT..],
        st.l_frame,
        &mut st.ho_circ_ptr,
        &mut st.ho_ener_circ,
        &mut st.ho_circ_size,
        &mut st.ho_lsp_circ,
        q_new,
        ENC,
        &mut [],
        &mut st.cng_buf_cnt,
        &mut st.cng_exc2_buf,
        &mut st.cng_qexc_buf,
        &mut st.cng_brate_buf,
        st.last_active_brate,
    );

    if sub(st.l_frame, L_FRAME) == 0 {
        // store LSPs@16k, potentially to be used in CNG@16k
        let at = st.ho_circ_ptr as usize * M as usize;
        let lsp_old16k = st.lsp_old16k;
        st.ho_lsp_circ2[at..at + M as usize].copy_from_slice(&lsp_old16k);
    }

    // Set 16k LSP flag for CNG buffer
    st.ho_16k_lsp[st.ho_circ_ptr as usize] = i16::from(sub(st.l_frame, L_FRAME) != 0);

    // efficient DTX hangover control
    if sub(st.burst_ho_cnt, 1) > 0 {
        dtx_hangover_control(st, lsp_new);
    }
}

/// The quantisation index of the energy of an FD-CNG SID frame (`old_enr_index_fx`): the energy
/// of the generated excitation `exc` (Q`q_new`), lowered for WB and wider input.
fn acelp_core_enc_sid_energy_index(st: &EncoderState, exc: &[i16], q_new: i16) -> i16 {
    let l_frame = st.l_frame;
    let mut maxv: i16 = 0;
    for &value in &exc[..l_frame as usize] {
        maxv = maxv.max(abs_s(value));
    }
    let scale = norm_s(maxv);
    let mut l_ener = l_deposit_l(1);
    if sub(l_frame, L_FRAME) == 0 {
        for pair in exc[..256].as_chunks::<2>().0 {
            let tmp16 = shl(pair[0], scale);
            let mut l_tmp = l_mult0(tmp16, tmp16);
            let tmp16 = shl(pair[1], scale);
            l_tmp = l_mac0(l_tmp, tmp16, tmp16); // 2*(Q_new+scale)
            l_ener = l_add(l_ener, l_shr(l_tmp, 7)); // 2*(Q_new+scale)+1, divide by L_frame done here
        }
    } else {
        // L_FRAME16k
        for pair in exc[..320].as_chunks::<2>().0 {
            let tmp16 = shl(pair[0], scale);
            let mut l_tmp = l_mult0(tmp16, tmp16);
            let tmp16 = shl(pair[1], scale);
            l_tmp = l_mac0(l_tmp, tmp16, tmp16); // 2*(Q_new+scale)
                                                 // 2*(Q_new+scale)+15+1-16+1, divide by L_frame done here (256/320 in Q15)
            l_ener = l_add(l_ener, l_shr(mult_32_16(l_tmp, 26214), 7));
        }
    }

    let hi = norm_l(l_ener);
    let lo = log2_norm_lc(l_shl(l_ener, hi));
    let hi = sub(30, add(hi, shl(add(q_new, scale), 1))); // log2 exp in Q2*(Q_new+scale)
    let l_tmp = l_comp(hi, lo); // Q16
    let mut enr = round_word(l_shl(l_tmp, 8)); // Q8 (16+8-16)

    // decrease the energy in case of WB input
    if sub(st.bwidth, NB) != 0 {
        let att = if sub(st.bwidth, WB) == 0 {
            if st.cng_mode >= 0 {
                // Bitrate adapted attenuation
                table_value(&ENR_ATT_FX, i32::from(st.cng_mode))
            } else {
                // Use least attenuation for higher bitrates
                ENR_ATT_FX[4]
            }
        } else {
            384 // Q8
        };
        enr = sub(enr, att);
    }

    // calculate the energy quantization index
    let enr_index = add(enr, 512); // Q8(2.0): enr + 2.0
    let enr_index = extract_l(l_shr(l_mult0(enr_index, STEP_SID_FX), 12 + 8)); // Q0 (8+12-(8+12))

    // limit the energy quantization index
    enr_index.clamp(0, 127)
}

/// The "encoding of CNG frames" part of `acelp_core_enc_fx` (SID and no-data frames): the CNG
/// parameters and excitation of the LP-CNG or the FD-CNG, the synthesis, the reset of the active
/// speech coder and the memories for the core switching.
fn acelp_core_enc_cng_frame(
    st: &mut EncoderState,
    input: &AcelpCoreInput<'_>,
    frame: &mut CoreFrame,
    lsp_new: &mut [i16],
    output: &mut AcelpCoreOutput<'_>,
) -> Result<(), CodecError> {
    let l_frame = st.l_frame;
    let q_new = input.q_new;
    let mut exc3 = [0i16; L_FRAME16K as usize];
    let mut syn1 = [0i16; L_FRAME16K as usize];

    if sub(st.cng_type, LP_CNG) == 0 {
        let mut q_env = [0i32; NUM_ENV_CNG as usize];
        let mut sid_bw: i16 = -1;
        let mut allow_cn_step: i16 = 0;

        // Run CNG post parameter update
        cng_params_postupd(
            st.ho_circ_ptr,
            &mut st.cng_buf_cnt,
            &st.cng_exc2_buf,
            &st.cng_qexc_buf,
            &st.cng_brate_buf,
            &mut st.ho_env_circ,
        );
        // encode CNG parameters
        let burst_ho_cnt = st.burst_ho_cnt;
        let mut lsf_new = frame.lsf_new;
        cng_enc(
            st,
            l_frame,
            &mut frame.aq,
            input.inp,
            input.inp_at,
            0,
            lsp_new,
            &mut lsf_new,
            &mut allow_cn_step,
            burst_ho_cnt,
            sub(q_new, 1),
            &mut q_env,
            &mut sid_bw,
        )?;
        frame.lsf_new = lsf_new;

        // comfort noise generation
        cng_exc(
            st.core_brate,
            l_frame,
            &mut st.enew,
            &mut st.cng_seed,
            &mut frame.old_exc,
            EXC_AT,
            &mut frame.exc2,
            &mut st.lp_ener,
            st.last_core_brate,
            st.first_cng,
            &mut st.cng_ener_seed,
            &mut frame.old_bwe_exc[BWE_EXC_AT..],
            allow_cn_step,
            &mut st.last_allow_cn_step,
            sub(st.prev_q_new, 1),
            sub(q_new, 1),
            st.num_ho,
            &q_env,
            &mut st.lp_env,
            &mut st.old_env,
            &mut st.exc_mem,
            &mut st.exc_mem1,
            sid_bw,
            &mut st.cng_ener_seed1,
            &mut exc3,
            st.opt_amr_wb,
        );
    } else {
        if st.core_brate == i32::from(SID_2K40) {
            let preemph_fac = st.preemph_fac;
            fd_cng_encode_sid(st, preemph_fac);
            st.last_cng_l_frame = st.l_frame;
        }

        generate_comfort_noise_enc(st, q_new, 1);

        let mut lsf_new = frame.lsf_new;
        if let Some(hs) = st
            .h_fd_cng_enc
            .as_ref()
            .and_then(|enc| enc.h_fd_cng_com.as_ref())
        {
            fd_cng_exc(
                hs,
                &mut st.cng_mode,
                l_frame,
                &st.lsp_old,
                st.first_cng,
                &mut st.lsp_cng,
                &mut frame.aq,
                lsp_new,
                &mut lsf_new,
                &mut frame.old_exc[EXC_AT..],
                &mut frame.exc2,
                &mut frame.old_bwe_exc[BWE_EXC_AT..],
            );
        }
        frame.lsf_new = lsf_new;

        copy(&frame.exc2, &mut exc3, l_frame);

        if st.core_brate == i32::from(SID_2K40) {
            st.old_enr_index = acelp_core_enc_sid_energy_index(st, &frame.old_exc[EXC_AT..], q_new);
        }
    }

    st.burst_ho_cnt = 0;

    // synthesis at 12.8kHz sampling rate
    let q_syn = st.q_syn;
    syn_12k8(
        l_frame,
        &frame.aq,
        &exc3,
        &mut syn1,
        &mut st.lp_dmem.mem_syn3,
        1,
        q_new,
        q_syn,
    );

    // reset the encoder
    cng_reset_enc(st, output.pitch_buf, output.voice_factors, 0);

    // update st->mem_syn1 for ACELP core switching
    st.mem_syn1 = st.lp_dmem.mem_syn3;

    // update ACELP core synthesis filter memory
    st.lp_dmem.mem_syn = st.lp_dmem.mem_syn3;

    // update old synthesis buffer - needed for ACELP internal sampling rate switching
    let tail = usize::try_from(l_frame - L_SYN_MEM).unwrap_or(0);
    st.lp_dmem
        .mem_syn_r
        .copy_from_slice(&syn1[tail..tail + L_SYN_MEM as usize]);

    // save and delay synthesis to be used by SWB BWE
    save_old_syn(
        l_frame,
        &syn1,
        output.old_syn_12k8_16k,
        &mut st.old_syn_12k8_16k,
        st.preemph_fac,
        &mut st.mem_deemph_old_syn,
    );

    // Update MODE2 core switching memory
    let mut tmp16 = st.lp_dmem.syn[M as usize];
    e_util_deemph2(
        sub(q_new, 1),
        &mut syn1,
        st.preemph_fac,
        l_frame,
        &mut tmp16,
    );
    let tail = usize::try_from(l_frame - M - 1).unwrap_or(0);
    st.lp_dmem
        .syn
        .copy_from_slice(&syn1[tail..tail + M as usize + 1]);
    Ok(())
}

/// The ACELP@12k8 / ACELP@16k switching part of `acelp_core_enc_fx`: convert the old quantised
/// LSPs, interpolate the unquantised ones again, reset the LPC memories and resample the
/// synthesis filter memories.
#[allow(clippy::too_many_arguments)]
fn acelp_core_enc_rate_switching(
    st: &mut EncoderState,
    frame: &mut CoreFrame,
    a: &mut [i16],
    aw: &mut [i16],
    lsp_new: &[i16],
    lsp_mid: &mut [i16],
    int_fs: i16,
) {
    // in case of switching, do not apply BPF
    st.bpf_off = 1;

    // force safety-net LSFQ in the first frames after ACELP@12k8/ACELP@16k switching
    st.nb_acelp_frames = 1;

    // convert old quantized LSP vector
    if sub(st.l_frame, L_FRAME) == 0 {
        st.rate_switching_reset = lsp_convert_poly(&mut st.lsp_old, st.l_frame, 0);
    } else {
        st.rate_switching_reset = st.rate_switching_reset_16k_hz;
        let lsp_old16k = st.lsp_old16k;
        copy(&lsp_old16k, &mut st.lsp_old, M);
    }

    // convert old quantized LSF vector
    lsp2lsf(&st.lsp_old, &mut st.lsf_old, M, i32::from(int_fs));

    // interpolation of unquantized ISPs
    if st.rate_switching_reset != 0 {
        // extrapolation in case of unstable LSP
        int_lsp4(st.l_frame, lsp_mid, lsp_mid, lsp_new, a, M, 0);
    } else {
        int_lsp4(st.l_frame, &st.lsp_old, lsp_mid, lsp_new, a, M, 0);
    }

    // Reset LPC mem
    copy(&GEWB_AVE_FX, &mut st.mem_ar, M);
    set16(&mut st.mem_ma, 0, M);

    // update synthesis filter memories
    synth_mem_updt2(
        st.l_frame,
        st.last_l_frame,
        &mut st.lp_dmem.old_exc,
        &mut st.lp_dmem.mem_syn_r,
        &mut st.lp_dmem.mem_syn2,
        Some(&mut st.lp_dmem.mem_syn),
        ENC,
    );
    frame.old_exc[..EXC_AT].copy_from_slice(&st.lp_dmem.old_exc);
    copy(&st.lp_dmem.mem_syn2, &mut st.mem_syn1, M);
    let mem_syn2 = st.lp_dmem.mem_syn2;
    copy(&mem_syn2, &mut st.lp_dmem.mem_syn3, M);

    // update Aw[] coefficients
    weight_a_subfr(shr(st.l_frame, 6), a, aw, st.gamma, M);
}

/// The part of `acelp_core_enc_fx` that codes a frame with the excitation coder `coder`: the LSF
/// quantisation, the residual, the energy prediction, the coder and the updates of the memories
/// that follow.
#[allow(clippy::too_many_arguments)]
fn acelp_core_enc_active_frame(
    st: &mut EncoderState,
    input: &AcelpCoreInput<'_>,
    frame: &mut CoreFrame,
    coder: FrameCoder,
    aw: &[i16],
    lsp_new: &mut [i16],
    lsp_mid: &mut [i16],
    output: &mut AcelpCoreOutput<'_>,
) -> Result<(), CodecError> {
    let l_frame = st.l_frame;
    let coder_type = frame.coder_type;
    let (q_new, shift) = (input.q_new, input.shift);
    let mut tmp_noise: i16 = 0;

    // After inactive period, use the most up-to-date ISPs
    if st.last_core_brate == i32::from(FRAME_NO_DATA) || st.last_core_brate == i32::from(SID_2K40) {
        let int_fs = if sub(l_frame, L_FRAME) == 0 {
            INT_FS_FX
        } else {
            INT_FS_16K_FX
        };
        let lsp_cng = st.lsp_cng;
        copy(&lsp_cng, &mut st.lsp_old, M);
        lsp2lsf(&st.lsp_cng, &mut st.lsf_old, M, i32::from(int_fs));
    }

    // Reset higher ACELP pre-quantizer in case of switching
    if st.use_acelp_preq == 0 {
        st.mem_deemp_pre_q = 0;
        st.mem_preemp_pre_q = 0;
        st.last_nq_pre_q = 0;
    }
    st.use_acelp_preq = 0;

    // SC-VBR - back-up memories for LSF quantizer and synthesis filter (only the PPP bump-up reads
    // them)
    let backup = (coder == FrameCoder::Ppp)
        .then(|| LsfSynMemBackupValues::take(st, lsp_new, &frame.lsf_new, lsp_mid));

    // LSF Quantization, A[z] calculation
    let nb_acelp_frames = st.nb_acelp_frames;
    lsf_enc(
        st,
        l_frame,
        coder_type,
        &mut frame.lsf_new,
        lsp_new,
        lsp_mid,
        &mut frame.aq,
        nb_acelp_frames,
        q_new,
    );

    // Calculation of LP residual (filtering through A[z] filter)
    calc_residu(
        input.inp,
        input.inp_at,
        &mut frame.res,
        &frame.aq,
        l_frame,
        st.opt_dtx_on,
        &mut st.burst_ho_cnt,
        st.bwidth,
        st.cng_mode,
        input.vad_hover_flag,
        input.vad_flag,
    );

    // Calculation of prediction for scaled innovation energy (for memory-less gain quantizer)
    if (sub(coder_type, UNVOICED) != 0
        && sub(coder_type, AUDIO) != 0
        && sub(coder_type, INACTIVE) != 0
        && !(st.core_brate <= i32::from(ACELP_8K00) && sub(coder_type, TRANSITION) != 0))
        || (sub(coder_type, INACTIVE) == 0 && st.total_brate >= i32::from(ACELP_32K))
    {
        let nb_bits = table_value(
            &ES_PRED_BITS_TBL,
            bit_alloc_idx(st.core_brate, coder_type, -1, -1),
        );
        let mut indice: i16 = 0;
        es_pred_enc(
            &mut frame.es_pred,
            &mut indice,
            l_frame,
            &frame.res,
            input.voicing,
            nb_bits,
            0,
            q_new,
        );
        push_indice(st, IND_ES_PRED, indice as u16, nb_bits);
    }

    // Encode excitation according to coding type
    acelp_core_enc_excitation(
        st,
        input,
        frame,
        coder,
        aw,
        (lsp_new, lsp_mid),
        backup.as_ref(),
        output,
        &mut tmp_noise,
    )?;
    // (a PPP frame that was bumped up changed the coding type)
    let coder_type = frame.coder_type;

    // update st->mem_syn1 for ACELP core switching
    let mem_syn = st.lp_dmem.mem_syn;
    copy(&mem_syn, &mut st.mem_syn1, M);

    // update old synthesis buffer - needed for ACELP internal sampling rate switching
    let tail = usize::try_from(l_frame - L_SYN_MEM).unwrap_or(0);
    st.lp_dmem
        .mem_syn_r
        .copy_from_slice(&frame.syn[tail..tail + L_SYN_MEM as usize]);

    // save and delay synthesis to be used by SWB BWE
    save_old_syn(
        l_frame,
        &frame.syn,
        output.old_syn_12k8_16k,
        &mut st.old_syn_12k8_16k,
        st.preemph_fac,
        &mut st.mem_deemph_old_syn,
    );

    // Update MODE2 core switching memory
    let mut syn1 = [0i16; L_FRAME16K as usize];
    copy(&frame.syn, &mut syn1, l_frame);
    e_util_deemph2(
        sub(q_new, 1),
        &mut syn1,
        st.preemph_fac,
        l_frame,
        &mut st.lp_dmem.syn[M as usize],
    );
    let tail = usize::try_from(l_frame - M - 1).unwrap_or(0);
    st.lp_dmem
        .syn
        .copy_from_slice(&syn1[tail..tail + M as usize + 1]);

    // Modify the excitation signal when the noise is stationary
    if sub(st.nelp_mode, 1) != 0 {
        let l_eps_p = [
            l_comp(input.eps_p_h[2], input.eps_p_l[2]),
            l_comp(input.eps_p_h[M as usize], input.eps_p_l[M as usize]),
        ];
        copy(&frame.old_exc[EXC_AT..], &mut frame.exc2, l_frame);
        stat_noise_uv_enc(
            st,
            coder_type,
            &l_eps_p,
            lsp_new,
            lsp_mid,
            &mut frame.aq,
            &mut frame.exc2,
            q_new,
        );
    }

    // Encode supplementary information for Frame Error Concealment
    let mut last_pulse_pos = st.last_pulse_pos;
    let (clas, total_brate, core_brate) = (st.clas, st.total_brate, st.core_brate);
    fec_encode(
        st,
        &frame.syn,
        coder_type,
        clas,
        output.pitch_buf,
        &frame.res,
        &mut last_pulse_pos,
        l_frame,
        total_brate,
        core_brate,
        q_new,
        shift,
    );
    st.last_pulse_pos = last_pulse_pos;

    let subframe = if sub(l_frame, L_FRAME) == 0 { 2 } else { 3 };
    let start = subframe * (M as usize + 1);
    st.cur_sub_aq
        .copy_from_slice(&frame.aq[start..start + M as usize + 1]);

    Ok(())
}

/// The dispatch of `acelp_core_enc_fx` on the type of the frame: the coder of the excitation.
/// `backup` is the backup of the LSF quantiser and synthesis filter memories a PPP frame takes
/// before the LSFs are quantised, and `(lsp_new, lsp_mid)` the vectors to quantise and the
/// mid-frame one.
#[allow(clippy::too_many_arguments)]
fn acelp_core_enc_excitation(
    st: &mut EncoderState,
    input: &AcelpCoreInput<'_>,
    frame: &mut CoreFrame,
    coder: FrameCoder,
    aw: &[i16],
    (lsp_new, lsp_mid): (&mut [i16], &mut [i16]),
    backup: Option<&LsfSynMemBackupValues>,
    output: &mut AcelpCoreOutput<'_>,
    tmp_noise: &mut i16,
) -> Result<(), CodecError> {
    let l_frame = st.l_frame;
    let (q_new, shift, coder_type) = (input.q_new, input.shift, frame.coder_type);
    match coder {
        FrameCoder::Nelp => {
            // SC-VBR - NELP frames
            encod_nelp(
                st,
                input.inp,
                input.inp_at,
                aw,
                &frame.aq,
                &mut frame.res,
                &mut frame.syn,
                tmp_noise,
                &mut frame.old_exc,
                EXC_AT,
                &mut frame.exc2,
                output.pitch_buf,
                output.voice_factors,
                &mut frame.old_bwe_exc,
                BWE_EXC_AT,
                q_new,
                shift,
            );
        }
        FrameCoder::Unvoiced => {
            // UNVOICED frames (Gauss. excitation)
            encod_unvoiced(
                st,
                input.inp,
                input.inp_at,
                aw,
                &frame.aq,
                input.vad_flag,
                &frame.res,
                &mut frame.syn,
                tmp_noise,
                &mut frame.old_exc,
                EXC_AT,
                output.pitch_buf,
                output.voice_factors,
                &mut frame.old_bwe_exc,
                BWE_EXC_AT,
                q_new,
                shift,
            );
        }
        FrameCoder::Transition => {
            frame.tc_subfr = encod_tran(
                st,
                l_frame,
                input.inp,
                input.inp_at,
                aw,
                &frame.aq,
                coder_type,
                frame.es_pred,
                &frame.t_op,
                input.voicing,
                &frame.res,
                &mut frame.syn,
                &mut frame.old_exc,
                EXC_AT,
                &mut frame.exc2,
                output.pitch_buf,
                output.voice_factors,
                &mut frame.old_bwe_exc,
                BWE_EXC_AT,
                input.gsc_attack_flag,
                input.sharp_flag,
                output.unbits,
                shift,
                q_new,
            )?;
        }
        FrameCoder::Ppp => {
            encod_ppp(
                st,
                input.inp,
                input.inp_at,
                aw,
                &frame.aq,
                &mut frame.coder_type,
                input.sharp_flag,
                &frame.t_op,
                input.voicing,
                &frame.res,
                &mut frame.syn,
                &mut frame.old_exc,
                EXC_AT,
                &mut frame.exc2,
                output.pitch_buf,
                output.voice_factors,
                &mut frame.old_bwe_exc,
                BWE_EXC_AT,
                q_new,
                shift,
            )?;

            if st.bump_up != 0 {
                // PPP failed, bump up
                if let Some(backup) = backup {
                    // restore memories of LSF quantizer and synthesis filter
                    lsf_syn_mem_restore(st, backup, lsp_new, &mut frame.lsf_new, lsp_mid);
                }

                // redo LSF quantization
                let nb_acelp_frames = st.nb_acelp_frames;
                lsf_enc(
                    st,
                    l_frame,
                    frame.coder_type,
                    &mut frame.lsf_new,
                    lsp_new,
                    lsp_mid,
                    &mut frame.aq,
                    nb_acelp_frames,
                    q_new,
                );

                // recalculation of LP residual (filtering through A[z] filter)
                calc_residu(
                    input.inp,
                    input.inp_at,
                    &mut frame.res,
                    &frame.aq,
                    l_frame,
                    st.opt_dtx_on,
                    &mut st.burst_ho_cnt,
                    st.bwidth,
                    st.cng_mode,
                    0,
                    0,
                );
                st.burst_ho_cnt = 0;

                // VOICED frames in SC-VBR when bumped up
                acelp_core_enc_generic_voiced(st, input, frame, aw, output)?;
            }
        }
        FrameCoder::Audio => {
            // AUDIO and INACTIVE frames (coded by GSC technology)
            let lsf_new = frame.lsf_new;
            encod_audio(
                st,
                input.inp,
                input.inp_at,
                aw,
                &frame.aq,
                &frame.t_op,
                input.voicing,
                &frame.res,
                &mut frame.syn,
                &mut frame.old_exc,
                EXC_AT,
                output.pitch_buf,
                output.voice_factors,
                &mut frame.old_bwe_exc[BWE_EXC_AT..],
                input.gsc_attack_flag,
                coder_type,
                &lsf_new,
                tmp_noise,
                q_new,
                shift,
            );
        }
        FrameCoder::GenericVoiced => {
            // GENERIC, VOICED and INACTIVE frames (coded by AVQ technology)
            acelp_core_enc_generic_voiced(st, input, frame, aw, output)?;
        }
    }
    Ok(())
}

/// `encod_gen_voic_fx` of the dispatch of `acelp_core_enc_fx`, with the coding type the frame has
/// at that point (a PPP frame that was bumped up has a new one).
fn acelp_core_enc_generic_voiced(
    st: &mut EncoderState,
    input: &AcelpCoreInput<'_>,
    frame: &mut CoreFrame,
    aw: &[i16],
    output: &mut AcelpCoreOutput<'_>,
) -> Result<(), CodecError> {
    encod_gen_voic(
        st,
        st.l_frame,
        input.sharp_flag,
        input.inp,
        input.inp_at,
        aw,
        &frame.aq,
        frame.coder_type,
        frame.es_pred,
        &frame.t_op,
        input.voicing,
        &frame.res,
        &mut frame.syn,
        &mut frame.old_exc,
        EXC_AT,
        &mut frame.exc2,
        output.pitch_buf,
        output.voice_factors,
        &mut frame.old_bwe_exc,
        BWE_EXC_AT,
        output.unbits,
        input.shift,
        input.q_new,
    )
}

/// The "write ACELP unused bits" part of `acelp_core_enc_fx`: the reserved bits of the frame's
/// bit allocation.
fn acelp_core_enc_unused_bits(st: &mut EncoderState, coder_type: i16, tc_subfr: i16) {
    if st.core_brate == i32::from(SID_2K40)
        || st.core_brate == i32::from(FRAME_NO_DATA)
        || st.core_brate == i32::from(PPP_NELP_2K80)
    {
        return;
    }
    // reserved bits
    let mut n_bits = if sub(coder_type, AUDIO) == 0
        || (sub(coder_type, INACTIVE) == 0 && st.core_brate <= i32::from(ACELP_24K40))
    {
        0
    } else if sub(st.l_frame, L_FRAME) == 0 {
        table_value(
            &RESERVED_BITS_TBL,
            bit_alloc_idx(st.core_brate, coder_type, -1, tc_subfr2idx(tc_subfr)),
        )
    } else {
        0
    };
    while n_bits > 0 {
        let i = n_bits.min(16);
        push_indice(st, IND_UNUSED, 0, i);
        n_bits = sub(n_bits, i);
    }
}

/// The "apply non linearity in case of SWB TBE" part of `acelp_core_enc_fx`: the SHB excitation's
/// non-linearity into `bwe_exc_extended`.
fn acelp_core_enc_non_linearity(
    st: &mut EncoderState,
    input: &AcelpCoreInput<'_>,
    frame: &CoreFrame,
    output: &mut AcelpCoreOutput<'_>,
) {
    let tbe = |extl: i16| extl == SWB_TBE || extl == WB_TBE || extl == FB_TBE;
    if (sub(st.last_opt_sc_vbr, 1) == 0 && st.opt_sc_vbr == 0)
        || (tbe(st.extl) && !tbe(st.last_extl))
    {
        st.bwe_non_lin_prev_scale = 0;
        set16(&mut st.old_bwe_exc_extended, 0, NL_BUFF_OFFSET);
    }

    if st.opt_sc_vbr == 0 {
        // Apply a non linearity to the SHB excitation
        non_linearity(
            &frame.old_bwe_exc[BWE_EXC_AT..],
            output.bwe_exc_extended,
            L_FRAME32K,
            &mut st.bwe_non_lin_prev_scale,
            input.q_new,
            frame.coder_type,
            output.voice_factors,
            st.l_frame,
        );
    }
    if st.core_brate == i32::from(SID_2K40) || st.core_brate == i32::from(FRAME_NO_DATA) {
        st.bwe_non_lin_prev_scale = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::{GENERIC, VOICED};

    /// Run `acelp_core_enc` on a zeroed state whose fields the test chose, with empty signals (a
    /// refused call never reads them), and return the result and the state.
    fn run(
        prepare: impl FnOnce(&mut EncoderState),
        coder_type: i16,
    ) -> (Result<(), CodecError>, Box<EncoderState>) {
        let mut st = Box::new(EncoderState::zeroed());
        st.nb_acelp_frames = 5;
        st.bpf_off = 7;
        st.last_core = HQ_CORE;
        prepare(&mut st);
        let zeros = [0i16; 400];
        let input = AcelpCoreInput {
            inp: &zeros,
            inp_at: 16,
            vad_flag: 1,
            pitch: &zeros,
            voicing: &zeros,
            eps_p_h: &zeros,
            eps_p_l: &zeros,
            coder_type,
            sharp_flag: 0,
            vad_hover_flag: 0,
            gsc_attack_flag: 0,
            q_new: 0,
            shift: 0,
        };
        let (mut a, mut aw) = ([0i16; 85], [0i16; 85]);
        let (mut lsp_new, mut lsp_mid) = ([0i16; 16], [0i16; 16]);
        let mut bwe_exc_extended = [0i32; 652];
        let (mut voice_factors, mut pitch_buf) = ([0i16; 5], [0i16; 5]);
        let mut old_syn = [0i16; 320];
        let mut unbits = 0i16;
        let result = acelp_core_enc(
            &mut st,
            &input,
            &mut a,
            &mut aw,
            &mut lsp_new,
            &mut lsp_mid,
            &mut AcelpCoreOutput {
                bwe_exc_extended: &mut bwe_exc_extended,
                voice_factors: &mut voice_factors,
                old_syn_12k8_16k: &mut old_syn,
                pitch_buf: &mut pitch_buf,
                unbits: &mut unbits,
            },
        );
        (result, st)
    }

    #[test]
    fn an_lp_cng_sid_frame_ends_the_speech_burst_and_resets_the_active_speech_coder() {
        for rate in [i32::from(SID_2K40), i32::from(FRAME_NO_DATA)] {
            let (result, st) = run(
                |st| {
                    st.core_brate = rate;
                    st.l_frame = L_FRAME;
                    st.cng_type = LP_CNG;
                    st.burst_ho_cnt = 5;
                    st.lp_dmem.mem_w0 = 99;
                },
                GENERIC,
            );
            result.expect("a comfort noise frame");
            assert_eq!(st.burst_ho_cnt, 0, "rate {rate}");
            // the active speech coder is reset (cng_reset_enc)
            assert_eq!(st.lp_dmem.mem_w0, 0, "rate {rate}");
            // the frame after a comfort noise segment restarts with the safety-net LSF quantiser
            assert_eq!(st.nb_acelp_frames, 1, "rate {rate}");
        }
    }

    #[test]
    fn the_cng_parameters_of_an_active_frame_advance_the_hangover_ring() {
        let mut st = Box::new(EncoderState::zeroed());
        st.l_frame = L_FRAME;
        st.ho_circ_ptr = 3;
        st.burst_ho_cnt = 0;
        let frame = CoreFrame {
            old_exc: [0; L_EXC as usize],
            lsf_new: [0; M as usize],
            aq: [0; NB_SUBFR16K as usize * (M as usize + 1)],
            syn: [0; L_FRAME16K as usize],
            res: [0; L_FRAME16K as usize],
            exc2: [0; L_FRAME16K as usize],
            old_bwe_exc: [0; OLD_BWE_EXC_LENGTH],
            es_pred: 0,
            tc_subfr: 0,
            t_op: [0; 3],
            coder_type: GENERIC,
        };
        let lsp_new = [1234i16; M as usize];
        st.lsp_old16k = [77; 16];
        acelp_core_enc_update_cng_parameters(&mut st, &frame, &lsp_new, 0);
        assert_eq!(st.ho_circ_ptr, 4);
        assert_eq!(&st.ho_lsp_circ[4 * 16..5 * 16], &lsp_new);
        // 12.8 kHz frame: the 16 kHz LSPs are stored, and the flag says the LSPs are not 16 kHz
        assert_eq!(&st.ho_lsp_circ2[4 * 16..5 * 16], &[77i16; 16]);
        assert_eq!(st.ho_16k_lsp[4], 0);
        st.l_frame = L_FRAME16K;
        acelp_core_enc_update_cng_parameters(&mut st, &frame, &lsp_new, 0);
        assert_eq!(st.ho_16k_lsp[5], 1);
    }

    #[test]
    fn the_frame_coder_follows_the_reference_dispatch_order() {
        let pick = |nelp: i16, ppp: i16, brate: i32, coder_type: i16| {
            let mut st = Box::new(EncoderState::zeroed());
            st.nelp_mode = nelp;
            st.ppp_mode = ppp;
            st.core_brate = brate;
            select_frame_coder(&st, coder_type)
        };
        // NELP before everything, then unvoiced, transition, PPP, audio, generic / voiced
        assert_eq!(pick(1, 1, 8000, UNVOICED), FrameCoder::Nelp);
        assert_eq!(pick(0, 1, 8000, UNVOICED), FrameCoder::Unvoiced);
        assert_eq!(pick(0, 1, 8000, TRANSITION), FrameCoder::Transition);
        assert_eq!(pick(0, 1, 8000, GENERIC), FrameCoder::Ppp);
        assert_eq!(pick(0, 0, 8000, AUDIO), FrameCoder::Audio);
        assert_eq!(pick(0, 0, 24400, INACTIVE), FrameCoder::Audio);
        assert_eq!(pick(0, 0, 32000, INACTIVE), FrameCoder::GenericVoiced);
        assert_eq!(pick(0, 0, 13200, VOICED), FrameCoder::GenericVoiced);
    }

    #[test]
    fn the_open_loop_pitch_is_scaled_by_1_25_and_rounded_for_the_16k_core() {
        for pitch in 0i16..=300 {
            let mut t_op = [pitch, pitch + 1, 77];
            t_op_to_16khz(&mut t_op);
            let expected = |value: i16| (f64::from(value) * 1.25 + 0.5).floor() as i16;
            assert_eq!(
                t_op,
                [expected(pitch), expected(pitch + 1), expected(pitch + 1)]
            );
        }
    }

    #[test]
    fn a_table_index_outside_the_table_reads_zero() {
        assert_eq!(table_value(&[4, 5, 6], 1), 5);
        assert_eq!(table_value(&[4, 5, 6], 3), 0);
        assert_eq!(table_value(&[4, 5, 6], -1), 0);
    }
}
