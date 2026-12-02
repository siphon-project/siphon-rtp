//! TS 26.442 `lib_enc/enc_prm.c`: the parameter writer of the primary-mode encoder (`enc_prm`: the
//! frame header, the LPC indices and the ACELP or TCX20 payload) and the channel-aware (RF) partial
//! copy writer (`enc_prm_rf`).
//!
//! What `enc_prm` does not write returns [`CodecError::Unsupported`] naming the function before
//! anything is written (see `unported_callee`): the algebraic LPC quantiser's indices
//! (`encode_lpc_avq`, `lpcQuantization == 0`, the TCX-only rates).

use crate::evs::cnst::{
    ACELP_CORE, ACELP_FIXED_CDK_NB, ACELP_MODE_MAX, ALDO_WINDOW, FULL_OVERLAP, GENERIC,
    G_LPC_RECOVERY_BITS, HALF_OVERLAP, HQ_CORE, INACTIVE, MIN_OVERLAP, MODE1, MODE2,
    NBITS_NOISE_FILL_LEVEL, NOT_SUPPORTED, NPRM_CTX_HM, NPRM_DIV, RF_TCXFD, RF_TCXTD1, RF_TCXTD2,
    TCX_10_CORE, TCX_20_CORE, TRANSITION, UNVOICED_CLAS, UNVOICED_TRANSITION, VOICED, VOICED_CLAS,
    VOICED_TRANSITION,
};
use crate::evs::cnst::{IGF_GRID_LB_NORM, IGF_GRID_LB_TRAN, KTCXHMNUMGAINBITS, NPRM_RESQ};
use crate::evs::com::ari_hm::{ContextHmConfig, HmConfigList};
use crate::evs::com::bitstream::{push_next_bits, push_next_indice, IndiceSink};
use crate::evs::com::tcx_utils::set_tns_config;
use crate::evs::enc::ac_context_mapping_enc::ac_context_mapping_encode2_no_mem_s17_lc;
use crate::evs::enc::ari_hm_enc::encode_index;
use crate::evs::enc::decision_matrix_enc::{sig2ind, signalling_mode1_tcx20_enc};
use crate::evs::enc::guided_plc_enc::enc_prm_side_info;
use crate::evs::enc::igf_enc::{
    igf_enc_write_bitstream, igf_enc_write_concatenated_bitstream, BitOffset,
};
use crate::evs::enc::lsf_msvq_ma_enc::{enc_lsf_tcxlpc, lsf_bctcvq_encprm, lsf_msvq_ma_encprm};
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::tns_base_enc::write_tns_data;
use crate::evs::rom::{
    ACELP_BPF_BITS, ACELP_CDK_BITS, ACELP_GAINS_BITS, ACELP_GAINS_MODE, ACELP_LTF_MODE,
    ACELP_LTP_BITS_SFR, ACELP_LTP_MODE, ACELP_NRG_BITS, ACELP_SIG_TBL, FRAMESIZECONFIG,
    LSF_NUMBITS,
};
use crate::itu::basic_ops::{add, l_sub, mult, shl, shr, sub};
use crate::CodecError;

// Derived constants of lib_com/cnst_fx.h that the generator does not emit.
const RF_NOPRED: i16 = ACELP_MODE_MAX + 1;
const RF_GENPRED: i16 = ACELP_MODE_MAX + 2;
const RF_NELP: i16 = ACELP_MODE_MAX + 3;

/// `enc_prm_rf`: write the RF partial copy of the frame `fec_offset` frames back (its frame type
/// `rf_frame_type`) into the indice list. The last three bits are always the frame type and the two
/// before it the FEC offset (TS 26.445 §5.8.2).
///
/// Fails when `fec_offset` is outside the 0..=7 range the RF buffers hold or the frame type is
/// not one the partial copy defines; the reference reads out of bounds there.
pub fn enc_prm_rf(
    st: &mut EncoderState,
    rf_frame_type: i16,
    fec_offset: i16,
) -> Result<(), CodecError> {
    let offset = usize::try_from(fec_offset)
        .ok()
        .filter(|&offset| offset < st.rf_indx_frametype.len())
        .ok_or(CodecError::Malformed("RF FEC offset out of range"))?;
    let nb_subfr = st.nb_subfr;

    // partial copy bitstream writing
    if sub(rf_frame_type, RF_TCXFD) >= 0 && sub(rf_frame_type, RF_TCXTD2) <= 0 {
        // TCX frames partial copy write

        // LSF indices
        if sub(rf_frame_type, RF_TCXFD) == 0 {
            for (vq, bits) in LSF_NUMBITS.iter().enumerate() {
                push_next_indice(st, st.rf_indx_lsf[offset][vq] as u16, *bits);
            }
        }

        // classification
        let clas = st.rf_clas[offset];
        let index: u16 = if sub(clas, UNVOICED_CLAS) == 0 {
            0
        } else if sub(clas, VOICED_TRANSITION) == 0 || sub(clas, UNVOICED_TRANSITION) == 0 {
            1
        } else if sub(clas, VOICED_CLAS) == 0 {
            2
        } else {
            3
        };
        push_next_indice(st, index, 2);

        if sub(rf_frame_type, RF_TCXFD) == 0 {
            // TCX global gain = 7 bits
            push_next_indice(st, st.rf_gain_tcx[offset] as u16, 7);
        } else if (sub(rf_frame_type, RF_TCXTD1) == 0 || sub(rf_frame_type, RF_TCXTD2) == 0)
            && st.tcxltp != 0
        {
            // LTP data
            push_next_indice(st, st.rf_tcxltp_param[offset] as u16, 9);
        }
    } else if sub(rf_frame_type, RF_NELP) == 0 {
        // NELP bitstream writing

        // LSF indices
        push_next_indice(st, st.rf_indx_lsf[offset][0] as u16, 8);
        push_next_indice(st, st.rf_indx_lsf[offset][1] as u16, 8);

        // NELP gain indices
        push_next_indice(st, st.rf_indx_nelp_i_g1[offset] as u16, 5);
        push_next_indice(st, st.rf_indx_nelp_i_g2[offset][0] as u16, 6);
        push_next_indice(st, st.rf_indx_nelp_i_g2[offset][1] as u16, 6);

        // NELP filter selection index
        push_next_indice(st, st.rf_indx_nelp_fid[offset] as u16, 2);

        // tbe gainFr
        push_next_indice(st, st.rf_indx_tbe_gain_fr[offset] as u16, 5);
    } else if sub(rf_frame_type, 4) >= 0 {
        // rf_frame_type ALL_PRED: 4, NO_PRED: 5, GEN_PRED: 6
        let frame_type = usize::try_from(rf_frame_type)
            .ok()
            .filter(|&frame_type| frame_type < ACELP_LTP_MODE[1][1].len())
            .ok_or(CodecError::Malformed("RF frame type out of range"))?;

        // LSF indices
        push_next_indice(st, st.rf_indx_lsf[offset][0] as u16, 8);
        push_next_indice(st, st.rf_indx_lsf[offset][1] as u16, 8);

        // ES pred
        push_next_indice(st, st.rf_indx_es_pred[offset] as u16, 3);

        let ltp_mode = ACELP_LTP_MODE[1][1][frame_type] as usize;
        let ltf_mode = ACELP_LTF_MODE[1][1][frame_type];
        let gains_mode = ACELP_GAINS_MODE[1][1][frame_type] as usize;

        // Subframe parameters
        for sfr in 0..usize::try_from(nb_subfr).unwrap_or(0).min(5) {
            // Pitch lag (5, or 8 bits)
            let n = ACELP_LTP_BITS_SFR[ltp_mode][sfr];
            if n != 0 {
                push_next_indice(st, st.rf_indx_pitch[offset][sfr] as u16, n);
            }

            // Adaptive codebook filtering (1 bit)
            if sub(ltf_mode, 2) == 0 {
                push_next_indice(st, st.rf_indx_ltf_mode[offset][sfr] as u16, 1);
            }

            // Innovative codebook
            if sub(rf_frame_type, RF_NOPRED) == 0
                || (sub(rf_frame_type, RF_GENPRED) == 0 && (sfr == 0 || sfr == 2))
            {
                push_next_indice(st, st.rf_indx_fcb[offset][sfr] as u16, 7);
            }

            // Gains (5b, 6b or 7b / subfr)
            if sfr == 0 || sfr == 2 {
                let n = ACELP_GAINS_BITS[gains_mode];
                push_next_indice(st, st.rf_indx_gain[offset][sfr] as u16, n);
            }
        }
        // tbe gainFr
        push_next_indice(st, st.rf_indx_tbe_gain_fr[offset] as u16, 2);
    }

    // IMPORTANT: the last three bits are always the rf_frame_type in the bitstream (for both ACELP
    // and TCX partial copy); the rf_frame_type indicates the length of the partial copy payload at
    // the decoder. The 2 bits before the rf_frame_type contain the fec_offset.
    if sub(fec_offset, 2) == 0 {
        push_next_indice(st, 0, 2);
    } else if sub(fec_offset, 3) == 0 || sub(fec_offset, 5) == 0 || sub(fec_offset, 7) == 0 {
        push_next_indice(st, ((fec_offset - 1) / 2) as u16, 2);
    }

    // write RF frame type last in the bitstream
    push_next_indice(st, rf_frame_type as u16, 3);
    Ok(())
}

/// `prm[at]` of the parameter list `enc_prm` is given.
fn parameter(param: &[i16], at: i16) -> Result<i16, CodecError> {
    usize::try_from(at)
        .ok()
        .and_then(|at| param.get(at))
        .copied()
        .ok_or(CodecError::Malformed("parameter list too short"))
}

/// The reference function a frame needs that is not ported, if any: `enc_prm` refuses such a frame
/// before it writes a bit.
fn unported_callee(st: &EncoderState) -> Option<&'static str> {
    let core = st.core;
    if !(st.enable_tcx_lpc != 0 && core != ACELP_CORE) && st.lpc_quantization == 0 {
        return Some("encode_lpc_avq (lib_enc/qlpc_avq.c)");
    }
    None
}

/// `enc_prm_hm`: the harmonic-model flag of a TCX20 frame with the LPC-shaped arithmetic coder,
/// its periodicity index and (voiced frames) its gain index.
fn enc_prm_hm(prm_hm: &[i16], st: &mut EncoderState, l_frame: i16) -> Result<(), CodecError> {
    // Disable HM for non-GC,VC modes
    if sub(st.tcx_cfg.coder_type, VOICED) != 0 && sub(st.tcx_cfg.coder_type, GENERIC) != 0 {
        return Ok(());
    }

    // Flag
    let flag = parameter(prm_hm, 0)?;
    push_next_indice(st, flag as u16, 1);

    if flag != 0 {
        // Periodicy index
        let bandwidth = i16::from(sub(l_frame, 256) >= 0);
        encode_index(bandwidth, parameter(prm_hm, 1)?, st);

        if sub(st.tcx_cfg.coder_type, VOICED) == 0 {
            // Gain index
            push_next_indice(st, parameter(prm_hm, 2)? as u16, KTCXHMNUMGAINBITS);
        }
    }
    Ok(())
}

/// `enc_prm`: write the parameters of the frame (`param`, the LPC indices `param_lpc` with their
/// widths `bits_param_lpc` and count `no_param_lpc`): the frame header (core signalling, the
/// previous-mode flag for concealment, the TCX overlap mode), the LPC indices and the ACELP
/// subframe parameters or the TCX20 gain, noise level, LTP data and spectrum. `l_frame` is the
/// core frame length.
///
/// Fails with [`CodecError::Unsupported`] naming the function when the frame needs one that is not
/// ported (see the module documentation), and with [`CodecError::Malformed`] where the reference
/// asserts.
pub fn enc_prm<'a, H: HmConfigList<'a> + ?Sized>(
    coder_type: i16,
    param: &mut [i16],
    param_lpc: &[i16],
    st: &mut EncoderState,
    l_frame: i16,
    hm_cfg: &mut H,
    bits_param_lpc: &[i16],
    no_param_lpc: i16,
) -> Result<(), CodecError> {
    if let Some(function) = unported_callee(st) {
        return Err(CodecError::Unsupported(function));
    }
    let core = st.core;
    let last_core = st.last_core;
    let mut nbits_start = st.nb_bits_tot;

    // HEADER
    if sub(st.mdct_sw, MODE1) == 0 {
        // Adjust st->bits_frame_core not to subtract MODE2 bandwidth signaling
        let bandwidth_bits = FRAMESIZECONFIG
            .get(usize::try_from(st.frame_size_index).unwrap_or(usize::MAX))
            .ok_or(CodecError::Malformed("frame size index out of range"))?
            .bandwidth_bits;
        st.bits_frame_core = add(st.bits_frame_core, i16::from(bandwidth_bits));

        // Write MODE1 core mode signaling
        signalling_mode1_tcx20_enc(st, true)?;
    }

    // Modes (ACE_GC, ACE_UC, TCX20, TCX10...)
    if st.tcxonly != 0 {
        push_next_indice(st, u16::from(core == TCX_10_CORE), 1);
        let index: u16 = if sub(st.clas, UNVOICED_CLAS) == 0 {
            0
        } else if sub(st.clas, VOICED_TRANSITION) == 0 || sub(st.clas, UNVOICED_TRANSITION) == 0 {
            1
        } else if sub(st.clas, VOICED_CLAS) == 0 {
            2
        } else {
            3
        };
        push_next_indice(st, index, 2);
    } else if core == ACELP_CORE {
        // write the RF signalling information
        if sub(st.rf_mode, 1) == 0 {
            nbits_start = write_rf_signalling(st, coder_type, false)?;
        } else {
            push_next_indice(st, coder_type as u16, 3);
        }
    } else if sub(st.mdct_sw, MODE1) == 0 {
        // 2 bits instead of 3 as TCX is already signaled
        push_next_indice(st, st.tcx_cfg.coder_type as u16, 2);
    } else if sub(st.mdct_sw_enable, MODE2) == 0 {
        push_next_indice(st, 1, 1); // TCX
        push_next_indice(st, 0, 1); // not HQ_CORE
        push_next_indice(st, st.tcx_cfg.coder_type as u16, 2);
    } else if sub(st.rf_mode, 1) == 0 {
        let tcx_coder_type = st.tcx_cfg.coder_type;
        st.sharp_flag = i16::from(
            sub(tcx_coder_type, VOICED) == 0
                || sub(tcx_coder_type, GENERIC) == 0
                || sub(tcx_coder_type, TRANSITION) == 0,
        );
        nbits_start = write_rf_signalling(st, tcx_coder_type, true)?;
    } else {
        push_next_indice(st, (4 + st.tcx_cfg.coder_type) as u16, 3);
    }

    // Encode previous mode for error concealment
    if !(core == ACELP_CORE && st.tcx_cfg.lfac_next <= 0) {
        let mut tmp: u16 = 0;
        if sub(last_core, ACELP_CORE) != 0 || sub(core, TCX_10_CORE) == 0 {
            tmp = TCX_20_CORE as u16;
        }
        push_next_indice(st, tmp, 1);
    }

    // write TCX overlap mode (1 bit: full, 2 bits: half or no overlap)
    if core != ACELP_CORE {
        // 1 (NOT_SUPPORTED) is not allowed
        let mode = st.tcx_cfg.tcx_curr_overlap_mode;
        if mode == NOT_SUPPORTED || !(FULL_OVERLAP..=ALDO_WINDOW).contains(&mode) {
            return Err(CodecError::Malformed("TCX overlap mode not supported"));
        }
        let (nbits_tcx, overlap_code) = if sub(mode, MIN_OVERLAP) == 0 {
            (2, 2)
        } else if sub(mode, HALF_OVERLAP) == 0 {
            (2, 3)
        } else {
            (1, 0)
        };
        push_next_indice(st, overlap_code, nbits_tcx);
    }

    if st.plc_ext.enable_gplc != 0 {
        // encode side information.
        enc_prm_side_info(st);
    }

    if st.glr != 0 {
        if core != ACELP_CORE
            || sub(coder_type, INACTIVE) == 0
            || (st.last_core == ACELP_CORE && sub(st.last_coder_type_raw, INACTIVE) == 0)
            || st.glr_reset != 0
        {
            st.glr_idx[0] = 0;
        }

        if sub(core, ACELP_CORE) == 0 {
            push_next_indice(st, st.glr_idx[0] as u16, G_LPC_RECOVERY_BITS);
        }
    }

    st.glr_reset = 0;

    let nbits_header = sub(st.nb_bits_tot, nbits_start);

    // LPC PARAMETERS
    let nbits_lpc: i16;
    if st.enable_tcx_lpc != 0 && core != ACELP_CORE {
        // Encode the indices
        let mut indices = param_lpc;
        nbits_lpc = enc_lsf_tcxlpc(&mut indices, st);
    } else if sub(st.lpc_quantization, 1) == 0 {
        if l_sub(st.sr_core, 16000) == 0
            && sub(coder_type, VOICED) == 0
            && sub(core, ACELP_CORE) == 0
        {
            nbits_lpc = lsf_bctcvq_encprm(st, param_lpc, bits_param_lpc, no_param_lpc);
        } else {
            let mid_lpc = i16::from(st.acelp_cfg.mid_lpc);
            nbits_lpc = lsf_msvq_ma_encprm(
                st,
                param_lpc,
                core,
                coder_type,
                mid_lpc,
                bits_param_lpc,
                no_param_lpc,
            );
        }
    } else {
        // 0 (the algebraic quantiser) was refused by `unported_callee`
        return Err(CodecError::Malformed("LPC quant not supported"));
    }

    enc_prm_payload(
        st,
        param,
        l_frame,
        nbits_start,
        nbits_header,
        nbits_lpc,
        hm_cfg,
    )
}

/// What `enc_prm` writes after the LPC indices: the ACELP subframe parameters, or the gain, noise
/// level, LTP data, TNS data, harmonic model and spectrum of a TCX-20 frame or of the two windows
/// of a TCX-10 frame. `l_frame` is the core frame length, `nbits_start` the bit count the frame
/// started at, `nbits_header` the bits of the header and `nbits_lpc` those of the LPC indices.
pub fn enc_prm_payload<'a, H: HmConfigList<'a> + ?Sized>(
    st: &mut EncoderState,
    param: &mut [i16],
    l_frame: i16,
    nbits_start: i16,
    nbits_header: i16,
    nbits_lpc: i16,
    hm_cfg: &mut H,
) -> Result<(), CodecError> {
    let (core, last_core, nb_subfr) = (st.core, st.last_core, st.nb_subfr);
    let mut j: i16 = 0;

    // ACELP
    if core == ACELP_CORE {
        enc_prm_acelp(st, param, &mut j, nb_subfr)?;
    }

    // TCX20
    if core == TCX_20_CORE || core == HQ_CORE {
        enc_prm_tcx20(
            st,
            param,
            &mut j,
            last_core,
            nbits_start,
            l_frame,
            hm_cfg.config(0),
        )?;
    }

    // TCX10
    if core == TCX_10_CORE {
        enc_prm_tcx10(
            st,
            param,
            last_core,
            nbits_start,
            nbits_header,
            nbits_lpc,
            hm_cfg,
        )?;
    }

    // END
    let total_nbbits = sub(st.nb_bits_tot, nbits_start);

    // Check if total encoded bits does not exceed CBR target bits (->this must never happen)
    if st.bits_frame_core != 0 && total_nbbits > st.bits_frame_core {
        return Err(CodecError::Malformed(
            "core total bits exceed the CBR target",
        ));
    }
    Ok(())
}

/// The RF signalling of the first indices of an ACELP or TCX frame in the channel-aware mode: the
/// index of the key of the frame in the section of the bit rate in `acelp_sig_tbl`, then the core
/// flag (0 ACELP, 1 TCX). Returns the `nbits_start` the frame counts its bits from (3).
fn write_rf_signalling(
    st: &mut EncoderState,
    coder_type: i16,
    tcx: bool,
) -> Result<i16, CodecError> {
    let table = |at: usize| {
        ACELP_SIG_TBL
            .get(at)
            .copied()
            .ok_or(CodecError::Malformed("signalling table section not found"))
    };
    // find the section in the ACELP signalling table corresponding to bitrate
    let mut idx: usize = 0;
    while l_sub(table(idx)?, st.total_brate) != 0 {
        idx += 1;
    }

    // retrieve the number of bits for signalling
    idx += 1;
    let n_bits = table(idx)? as i16;

    // retrieve the signalling index
    idx += 1;
    let start_idx = idx;
    let key = sig2ind(coder_type, st.bwidth, st.sharp_flag, st.rf_mode);
    while l_sub(table(idx)?, key) != 0 {
        idx += 1;
    }
    push_next_indice(st, (idx - start_idx) as u16, n_bits);
    push_next_indice(st, u16::from(tcx), 1); // the core is ACELP (0) or TCX (1)
    Ok(3)
}

/// The ACELP payload of `enc_prm`: the adaptive bandpass filter gain, the mean energy and the
/// subframe parameters (pitch, filtering, innovation, gains).
fn enc_prm_acelp(
    st: &mut EncoderState,
    param: &[i16],
    j: &mut i16,
    nb_subfr: i16,
) -> Result<(), CodecError> {
    let cfg_index = |value: i16| {
        usize::try_from(value).map_err(|_| CodecError::Malformed("ACELP configuration index"))
    };

    // Adaptive BPF (2 bits)
    let n = *ACELP_BPF_BITS
        .get(cfg_index(st.acelp_cfg.bpf_mode)?)
        .ok_or(CodecError::Malformed("ACELP configuration index"))?;
    if n != 0 {
        push_next_indice(st, st.bpf_gain_param as u16, n);
    }

    // Mean energy (2 or 3 bits)
    let n = *ACELP_NRG_BITS
        .get(cfg_index(st.acelp_cfg.nrg_mode)?)
        .ok_or(CodecError::Malformed("ACELP configuration index"))?;
    if n != 0 {
        push_next_indice(st, parameter(param, *j)? as u16, n);
        *j = add(*j, 1);
    }

    // Subframe parameters
    for sfr in 0..usize::try_from(nb_subfr).unwrap_or(0) {
        // Pitch lag (4, 5, 6, 8 or 9 bits)
        let n = *ACELP_LTP_BITS_SFR
            .get(cfg_index(st.acelp_cfg.ltp_mode)?)
            .and_then(|row| row.get(sfr))
            .ok_or(CodecError::Malformed("ACELP configuration index"))?;
        if n != 0 {
            push_next_indice(st, parameter(param, *j)? as u16, n);
            *j = add(*j, 1);
        }

        // Adaptive codebook filtering (1 bit)
        if sub(st.acelp_cfg.ltf_mode, 2) == 0 {
            push_next_indice(st, parameter(param, *j)? as u16, 1);
            *j = add(*j, 1);
        }

        // Innovative codebook
        let j_old = *j;
        let cdk_index = st.acelp_cfg.fixed_cdk_index.get(sfr).copied().unwrap_or(-1);
        if !(0..ACELP_FIXED_CDK_NB).contains(&cdk_index) {
            return Err(CodecError::Malformed(
                "ACELP bits allocation: wrong fixed cdk bit allocation",
            ));
        }
        let cdk_bits = ACELP_CDK_BITS[cdk_index as usize];
        let wordcnt = shr(cdk_bits, 4);
        let bitcnt = cdk_bits & 15;

        for _ in 0..wordcnt {
            push_next_indice(st, parameter(param, *j)? as u16, 16);
            *j = add(*j, 1);
        }

        if bitcnt != 0 {
            push_next_indice(st, parameter(param, *j)? as u16, bitcnt);
            *j = add(*j, 1);
        }

        *j = add(j_old, 8);

        // Gains (5b, 6b or 7b / subfr)
        let gains_mode = st.acelp_cfg.gains_mode.get(sfr).copied().unwrap_or(-1);
        let n = *ACELP_GAINS_BITS
            .get(cfg_index(gains_mode)?)
            .ok_or(CodecError::Malformed("ACELP configuration index"))?;
        push_next_indice(st, parameter(param, *j)? as u16, n);
        *j = add(*j, 1);
    }
    Ok(())
}

/// The TCX20 payload of `enc_prm` (also the HQ core's TCX20 branch): the gain, the noise filling
/// level, the LTP data, the harmonic-model data, the IGF bitstream and the spectrum, written by the
/// LPC-shaped arithmetic coder bits or by `ACcontextMapping_encode2_no_mem_s17_LC`.
fn enc_prm_tcx20(
    st: &mut EncoderState,
    param: &mut [i16],
    j: &mut i16,
    last_core: i16,
    nbits_start: i16,
    l_frame: i16,
    hm_cfg: Option<&mut ContextHmConfig<'_>>,
) -> Result<(), CodecError> {
    let mut flag_ctx_hm = false;
    if st.enable_plc_waveadjust != 0 {
        push_next_indice(st, st.tonal_side_info as u16, 1);
    }

    // TCX Gain = 7 bits
    push_next_indice(st, parameter(param, *j)? as u16, 7);
    *j = add(*j, 1);

    // TCX Noise Filling = NBITS_NOISE_FILL_LEVEL bits
    push_next_indice(st, parameter(param, *j)? as u16, NBITS_NOISE_FILL_LEVEL);
    *j = add(*j, 1);

    // LTP data
    if st.tcxltp != 0 || l_sub(st.sr_core, 25600) > 0 {
        if parameter(param, *j)? != 0 {
            push_next_indice(st, 1, 1);
            push_next_indice(st, parameter(param, add(*j, 1))? as u16, 9);
            push_next_indice(st, parameter(param, add(*j, 2))? as u16, 2);
        } else {
            push_next_indice(st, 0, 1);
        }
    }
    *j = add(*j, 3);

    // TCX spectral data
    let mut lg = l_frame;
    let mut lg_fb = st.tcx_cfg.tcx_coded_lines;

    if last_core == ACELP_CORE {
        // ACE->TCX transition
        lg = add(lg, st.tcx_cfg.tcx_offset);
        lg_fb = add(lg_fb, shr(lg_fb, 2));
        if st.tcx_cfg.lfac_next < 0 {
            lg = sub(lg, st.tcx_cfg.lfac_next);
        }
    }

    // TNS data
    if st.tcx_cfg.f_is_tns_allowed != 0 {
        let n_tns_params = write_frame_tns_data(st, param, *j)?;
        *j = add(*j, n_tns_params);
    }

    let hm_size = shl(mult(st.tcx_cfg.bandwidth, lg), 1);
    if st.tcx_lpc_shaped_ari != 0 && sub(last_core, ACELP_CORE) != 0 {
        let at = usize::try_from(*j).map_err(|_| CodecError::Malformed("parameter index"))?;
        enc_prm_hm(param.get(at..).unwrap_or(&[]), st, hm_size)?;
    }

    // Context HM flag
    if st.tcx_cfg.ctx_hm != 0 && sub(last_core, ACELP_CORE) != 0 {
        let flag = parameter(param, *j)?;
        push_next_indice(st, flag as u16, 1);
        if flag != 0 {
            encode_index(
                i16::from(sub(hm_size, 256) >= 0),
                parameter(param, add(*j, 1))?,
                st,
            );
            flag_ctx_hm = true;
        }
    }
    *j = add(*j, NPRM_CTX_HM);

    if st.igf != 0 {
        st.h_igf_enc.info_total_bits_per_frame_written = 0;
        let grid = if sub(st.last_core, ACELP_CORE) == 0 {
            IGF_GRID_LB_TRAN
        } else {
            IGF_GRID_LB_NORM
        };
        let mut sink = IndiceSink::new(&mut st.ind_list, &mut st.next_ind, &mut st.nb_bits_tot);
        igf_enc_write_bitstream(
            &mut st.h_igf_enc,
            Some(&mut sink),
            BitOffset::TotalBitsPerFrameWritten,
            grid,
            1,
        );
    }
    let mut total_nbbits = sub(st.nb_bits_tot, nbits_start);
    if sub(st.rf_mode, 1) == 0 {
        total_nbbits = add(total_nbbits, st.rf_target_bits_write);
    }
    let nbits_tcx = sub(st.bits_frame_core, total_nbbits);

    if st.tcx_lpc_shaped_ari != 0 {
        *j = add(*j, 1);
        let at = usize::try_from(*j).map_err(|_| CodecError::Malformed("parameter index"))?;
        push_next_bits(st, param.get(at..).unwrap_or(&[]), nbits_tcx);
        *j = add(*j, nbits_tcx);
    } else {
        let at = usize::try_from(*j).map_err(|_| CodecError::Malformed("parameter index"))?;
        let lastnz = parameter(param, sub(*j, 1))?;
        let res_q_max_bits = NPRM_RESQ * i16::from(st.tcx_cfg.resq);
        let x = param
            .get_mut(at..)
            .ok_or(CodecError::Malformed("parameter list too short"))?;
        ac_context_mapping_encode2_no_mem_s17_lc(
            st,
            x,
            lg_fb,
            lastnz,
            nbits_tcx,
            res_q_max_bits,
            if flag_ctx_hm { hm_cfg } else { None },
        );
    }
    Ok(())
}

/// `WriteTnsData(st->tcx_cfg.pCurrentTnsConfig, prm + j, &nTnsParams, st, &nTnsBits)`: write the
/// TNS values of `param[j..]` and return their count. The reference dereferences the current
/// configuration, which the TNS analysis always selected; without one nothing is written.
fn write_frame_tns_data(st: &mut EncoderState, param: &[i16], j: i16) -> Result<i16, CodecError> {
    let Some((i, k)) = st.tcx_cfg.p_current_tns_config else {
        return Ok(0);
    };
    let at = usize::try_from(j).map_err(|_| CodecError::Malformed("parameter index"))?;
    // the configuration is small and read only: copy it so the state can be written
    let tns_config = st.tcx_cfg.tns_config[i][k].clone();
    let (mut n_tns_params, mut n_tns_bits) = (0i16, 0i16);
    write_tns_data(
        &tns_config,
        param.get(at..).unwrap_or(&[]),
        &mut n_tns_params,
        st,
        &mut n_tns_bits,
    );
    Ok(n_tns_params)
}

/// The TCX10 payload of `enc_prm`: the IGF bitstream the two windows share, then for each of the
/// two windows (`param` holds `NPRM_DIV` values each) its gain, noise filling level, LTP data (the
/// first window), TNS data, harmonic-model flag and the spectrum, whose bit budget is the half of
/// what the header, the LPC and the IGF bits left (`nbits_header`, `nbits_lpc`).
fn enc_prm_tcx10<'a, H: HmConfigList<'a> + ?Sized>(
    st: &mut EncoderState,
    param: &mut [i16],
    last_core: i16,
    nbits_start: i16,
    nbits_header: i16,
    nbits_lpc: i16,
    hm_cfg: &mut H,
) -> Result<(), CodecError> {
    let mut nbits_igf: i16 = 0;
    if st.igf != 0 {
        let mut sink = IndiceSink::new(&mut st.ind_list, &mut st.next_ind, &mut st.nb_bits_tot);
        nbits_igf = igf_enc_write_concatenated_bitstream(&st.h_igf_enc, &mut sink);
    }

    for k in 0..2i16 {
        let mut flag_ctx_hm = false;
        let prm_at = usize::try_from(k * NPRM_DIV).unwrap_or(0);
        let prm = param
            .get_mut(prm_at..)
            .ok_or(CodecError::Malformed("parameter list too short"))?;
        let mut j: i16 = 0;
        let total_nbbits = sub(st.nb_bits_tot, nbits_start);
        let nbits_tcx_before = total_nbbits;

        if st.enable_plc_waveadjust != 0 && k != 0 {
            push_next_indice(st, st.tonal_side_info as u16, 1);
        }

        // TCX Gain = 7 bits
        push_next_indice(st, parameter(prm, j)? as u16, 7);
        j = add(j, 1);

        // TCX Noise Filling = NBITS_NOISE_FILL_LEVEL bits
        push_next_indice(st, parameter(prm, j)? as u16, NBITS_NOISE_FILL_LEVEL);
        j = add(j, 1);

        // LTP data
        if k == 0 && (st.tcxltp != 0 || l_sub(st.sr_core, 25600) > 0) {
            // PLC pitch info for HB
            if parameter(prm, j)? != 0 {
                push_next_indice(st, 1, 1);
                push_next_indice(st, parameter(prm, add(j, 1))? as u16, 9);
                push_next_indice(st, parameter(prm, add(j, 2))? as u16, 2);
            } else {
                push_next_indice(st, 0, 1);
            }
        }
        j = add(j, 3);

        // TCX spectral data
        let lg_fb = shr(st.tcx_cfg.tcx_coded_lines, 1);

        // (the reference also adds the ACELP->TCX transition lines to `lg`, which this frame
        // type never reads)
        let lg_fb = if k == 0 && last_core == ACELP_CORE {
            // ACE->TCX transition
            add(lg_fb, shr(lg_fb, 1))
        } else {
            lg_fb
        };

        // TNS data
        if st.tcx_cfg.f_is_tns_allowed != 0 {
            set_tns_config(
                &mut st.tcx_cfg,
                0,
                i8::from(last_core == ACELP_CORE && k == 0),
            );
            let n_tns_params = write_frame_tns_data(st, prm, j)?;
            j = add(j, n_tns_params);
        }

        let hm_size = shl(mult(st.tcx_cfg.bandwidth, lg_fb), 1);

        // Context HM flag
        if st.tcx_cfg.ctx_hm != 0 && !(last_core == ACELP_CORE && k == 0) {
            let flag = parameter(prm, j)?;
            push_next_indice(st, flag as u16, 1);
            if flag != 0 {
                encode_index(
                    i16::from(sub(hm_size, 256) >= 0),
                    parameter(prm, add(j, 1))?,
                    st,
                );
                flag_ctx_hm = true;
            }
        }
        j = add(j, NPRM_CTX_HM);

        let total_nbbits = sub(st.nb_bits_tot, nbits_start);
        let nbits_tcx = sub(
            shr(
                sub(
                    add(
                        sub(
                            sub(sub(st.bits_frame_core, nbits_header), nbits_lpc),
                            nbits_igf,
                        ),
                        1,
                    ),
                    k,
                ),
                1,
            ),
            sub(total_nbbits, nbits_tcx_before),
        );

        let at = usize::try_from(j).map_err(|_| CodecError::Malformed("parameter index"))?;
        let lastnz = parameter(prm, sub(j, 1))?;
        let res_q_max_bits = NPRM_RESQ * i16::from(st.tcx_cfg.resq);
        let x = prm
            .get_mut(at..)
            .ok_or(CodecError::Malformed("parameter list too short"))?;
        let phm_cfg = if flag_ctx_hm {
            hm_cfg.config(usize::try_from(k).unwrap_or(0))
        } else {
            None
        };
        ac_context_mapping_encode2_no_mem_s17_lc(
            st,
            x,
            lg_fb,
            lastnz,
            nbits_tcx,
            res_q_max_bits,
            phm_cfg,
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::com::bitstream::reset_indices_enc;

    #[test]
    fn the_frame_type_closes_the_partial_copy_in_three_bits() {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        assert!(enc_prm_rf(&mut st, 0, 0).is_ok());
        assert_eq!((st.ind_list[0].value, st.ind_list[0].nb_bits), (0, 3));
        assert_eq!(st.nb_bits_tot, 3);
    }

    #[test]
    fn fec_offset_is_written_before_the_frame_type() {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        assert!(enc_prm_rf(&mut st, 0, 5).is_ok());
        // (5 - 1) / 2 in two bits, then the frame type
        assert_eq!((st.ind_list[0].value, st.ind_list[0].nb_bits), (2, 2));
        assert_eq!((st.ind_list[1].value, st.ind_list[1].nb_bits), (0, 3));
    }

    #[test]
    fn offsets_outside_the_rf_buffers_are_rejected() {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        assert!(enc_prm_rf(&mut st, 0, 9).is_err());
        assert!(enc_prm_rf(&mut st, 0, -1).is_err());
        assert!(enc_prm_rf(&mut st, 8, 0).is_err());
        assert_eq!(st.nb_bits_tot, 0);
    }
}
