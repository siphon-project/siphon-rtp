//! TS 26.442 `lib_enc/decision_matrix_enc_fx.c`: the operating point selection (core and extension
//! layer per bit rate and bandwidth, TS 26.445 §5.1.1) and the signalling bits that describe it.

use crate::evs::cnst::{
    ACELP_13K20, ACELP_16K40, ACELP_24K40, ACELP_48K, ACELP_64K, ACELP_7K20, ACELP_8K00,
    ACELP_9K60, ACELP_CORE, AMR_WB_CORE, FB, FB_BWE, FB_BWE_1K8, FB_BWE_HIGHRATE, FB_TBE,
    FB_TBE_3K0, FRAME_NO_DATA, HQCORE_NB_MIN_RATE, HQCORE_SWB_MIN_RATE, HQCORE_WB_MIN_RATE, HQ_96K,
    HQ_CORE, INACTIVE, IND_ACELP_SIGNALLING, IND_BWE_FLAG, IND_CORE, IND_HQ_BWIDTH,
    IND_HQ_SWITCHING_FLG, IND_LAST_L_FRAME, IND_MDCT_CORE, IND_PPP_NELP_MODE, LOW_RATE_HQ_CORE,
    LRMDCT_CROSSOVER_POINT, LR_MDCT, L_FRAME, MODE2, NB, NORMAL_HQ_CORE, PPP_NELP_2K80, SID_2K40,
    SWB, SWB_BWE, SWB_BWE_16K, SWB_BWE_1K6, SWB_BWE_HIGHRATE, SWB_CNG, SWB_TBE, SWB_TBE_1K6,
    SWB_TBE_2K8, TRANSITION, UNVOICED, VOICED, WB, WB_BWE, WB_BWE_0K35, WB_TBE, WB_TBE_1K05,
};
use crate::evs::com::bitstream::{push_indice, push_next_indice};
use crate::evs::enc::enc_prm::enc_prm_rf;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::ACELP_SIG_TBL;
use crate::itu::basic_ops::{add, l_sub, sub};
use crate::itu::stl2009::{l_mac0, l_mult0};
use crate::CodecError;

/// `SIG2IND_fx`: the ACELP signalling table key of a coder type, bandwidth, formant sharpening
/// flag and channel-aware flag.
#[must_use]
pub fn sig2ind(coder_type: i16, bandwidth: i16, sharp_flag: i16, rf_mode: i16) -> i32 {
    l_mac0(
        l_mac0(
            l_mac0(l_mult0(coder_type, 1), bandwidth, 1 << 3),
            sharp_flag,
            1 << 6,
        ),
        rf_mode,
        1 << 7,
    )
}

/// `decision_matrix_enc_fx`: select the core (ACELP / HQ), the extension layer (WB/SWB/FB BWE or
/// TBE) and the core bit rate from the bit rate, bandwidth and the speech/audio decisions.
/// Returns the HQ core type (`hq_core_type`, -1 when the core is not HQ).
///
/// Mirrors the table in the reference's header comment: TS 26.445 §5.1.1.
pub fn decision_matrix_enc(
    st: &mut EncoderState,
    sp_aud_decision1: i16,
    sp_aud_decision2: i16,
    coder_type: i16,
    vad_flag: i16,
) -> i16 {
    // initialization
    st.core = -1;
    st.extl = -1;
    st.extl_brate = 0;
    let mut hq_core_type: i16 = -1;
    st.igf = 0;

    // SID and FRAME_NO_DATA frames
    if st.opt_dtx_on != 0
        && (l_sub(st.core_brate, i32::from(SID_2K40)) == 0
            || l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) == 0)
    {
        st.core = ACELP_CORE;
        if l_sub(st.input_fs, 32000) >= 0 && sub(st.bwidth, SWB) >= 0 {
            st.extl = SWB_CNG;
        }
        st.rf_mode = 0;
        return hq_core_type;
    }

    st.core_brate = 0;

    if st.opt_sc_vbr != 0 {
        decision_matrix_enc_sc_vbr(st, sp_aud_decision1, coder_type, vad_flag);
        return hq_core_type;
    } else if sub(st.bwidth, NB) == 0 {
        // NB
        st.core = ACELP_CORE;
        if l_sub(st.total_brate, i32::from(HQCORE_NB_MIN_RATE)) >= 0
            && sub(sp_aud_decision1, 1) == 0
        {
            st.core = HQ_CORE;
        }
    } else if sub(st.bwidth, WB) == 0 {
        // WB
        st.core = ACELP_CORE;
        if (l_sub(st.total_brate, i32::from(HQCORE_WB_MIN_RATE)) >= 0
            && sub(sp_aud_decision1, 1) == 0)
            || l_sub(st.total_brate, HQ_96K) >= 0
        {
            st.core = HQ_CORE;
        } else if l_sub(st.total_brate, i32::from(ACELP_9K60)) < 0 {
            st.extl = WB_BWE;
        } else if l_sub(st.total_brate, i32::from(ACELP_16K40)) <= 0 {
            // Note: WB BWE is used exceptionally at 13.2 kbps if GSC is selected instead of LR-MDCT
            if sub(sp_aud_decision1, 1) == 0
                || sub(coder_type, INACTIVE) == 0
                || (sp_aud_decision1 == 0 && sub(sp_aud_decision2, 1) == 0)
            {
                st.extl = WB_BWE;
                st.extl_brate = i32::from(WB_BWE_0K35);
            } else {
                st.extl = WB_TBE;
                st.extl_brate = i32::from(WB_TBE_1K05);
            }
        }
    } else if sub(st.bwidth, SWB) == 0 || sub(st.bwidth, FB) == 0 {
        // SWB and FB
        decision_matrix_enc_swb(st, sp_aud_decision1, sp_aud_decision2, coder_type);
    }

    // Set HQ core type
    if sub(st.core, HQ_CORE) == 0 {
        hq_core_type = NORMAL_HQ_CORE;
        if (sub(st.bwidth, SWB) == 0 || sub(st.bwidth, WB) == 0)
            && l_sub(st.total_brate, i32::from(LRMDCT_CROSSOVER_POINT)) <= 0
        {
            // note that FB is always coded with NORMAL_HQ_CORE
            hq_core_type = LOW_RATE_HQ_CORE;
        } else if sub(st.bwidth, NB) == 0 {
            hq_core_type = LOW_RATE_HQ_CORE;
        }
    }

    // set core bitrate
    st.core_brate = l_sub(st.total_brate, st.extl_brate);

    if st.ini_frame == 0 {
        // avoid switching in the very first frame
        st.last_core = st.core;
        st.last_core_brate = st.core_brate;
        st.last_extl = st.extl;
    }

    hq_core_type
}

/// The SC-VBR branch of `decision_matrix_enc_fx`: PPP / NELP / ACELP at 7.2 or 8 kbit/s.
fn decision_matrix_enc_sc_vbr(
    st: &mut EncoderState,
    sp_aud_decision1: i16,
    coder_type: i16,
    vad_flag: i16,
) {
    st.core = ACELP_CORE;
    st.core_brate = i32::from(ACELP_7K20);
    st.total_brate = i32::from(ACELP_7K20);

    if sub(st.ppp_mode, 1) == 0 {
        // PPP mode
        st.core_brate = i32::from(PPP_NELP_2K80);
    } else if ((sub(coder_type, UNVOICED) == 0 || sub(coder_type, TRANSITION) == 0)
        && sp_aud_decision1 == 0)
        || sub(st.bwidth, NB) != 0
    {
        if sub(coder_type, UNVOICED) == 0
            && sub(vad_flag, 1) == 0
            && ((sub(st.last_bwidth, SWB) >= 0 && st.last_opt_sc_vbr == 1)
                || sub(st.last_bwidth, SWB) < 0)
            && (sub(st.last_core, HQ_CORE) != 0 || sub(st.bwidth, NB) != 0)
        {
            // NELP mode
            st.nelp_mode = 1;
            st.core_brate = i32::from(PPP_NELP_2K80);
        } else if sub(coder_type, TRANSITION) == 0
            || (sub(coder_type, UNVOICED) == 0 && sub(st.nelp_mode, 1) != 0)
            || ((sub(coder_type, crate::evs::cnst::AUDIO) == 0 || sub(coder_type, INACTIVE) == 0)
                && sub(st.bwidth, NB) != 0)
        {
            // silence portions
            st.core_brate = i32::from(ACELP_8K00);
            st.total_brate = i32::from(ACELP_8K00);
        }
    }
}

/// The SWB / FB branch of `decision_matrix_enc_fx`.
fn decision_matrix_enc_swb(
    st: &mut EncoderState,
    sp_aud_decision1: i16,
    sp_aud_decision2: i16,
    coder_type: i16,
) {
    if (l_sub(st.total_brate, i32::from(HQCORE_SWB_MIN_RATE)) >= 0 && sub(sp_aud_decision1, 1) == 0)
        || l_sub(st.total_brate, HQ_96K) >= 0
    {
        st.core = HQ_CORE;
        return;
    }
    st.core = ACELP_CORE;

    if l_sub(st.total_brate, i32::from(ACELP_13K20)) >= 0 && l_sub(st.total_brate, ACELP_48K) < 0 {
        // Note: SWB BWE is not used in case of GSC noisy speech
        // Note: SWB BWE is used exceptionally at 13.2 kbps if GSC is selected instead of LR-MDCT
        if (sub(sp_aud_decision1, 1) == 0
            || sub(coder_type, INACTIVE) == 0
            || (sp_aud_decision1 == 0 && sub(sp_aud_decision2, 1) == 0))
            && st.gsc_noisy_speech == 0
        {
            st.extl = SWB_BWE;
            st.extl_brate = i32::from(SWB_BWE_1K6);
            if sub(st.bwidth, FB) == 0 && l_sub(st.total_brate, i32::from(ACELP_24K40)) >= 0 {
                st.extl = FB_BWE;
                st.extl_brate = i32::from(FB_BWE_1K8);
            }
        } else {
            st.extl = SWB_TBE;
            st.extl_brate = i32::from(SWB_TBE_1K6);
            if l_sub(st.total_brate, i32::from(ACELP_24K40)) >= 0 {
                st.extl_brate = i32::from(SWB_TBE_2K8);
            }
            if sub(st.bwidth, FB) == 0 && l_sub(st.total_brate, i32::from(ACELP_24K40)) >= 0 {
                st.extl = FB_TBE;
                st.extl_brate = i32::from(FB_TBE_3K0);
            }
        }
    } else if l_sub(st.total_brate, ACELP_48K) >= 0 {
        st.extl = SWB_BWE_HIGHRATE;
        st.extl_brate = i32::from(SWB_BWE_16K);
        if sub(st.bwidth, FB) == 0 {
            st.extl = FB_BWE_HIGHRATE;
        }
    }
}

/// The `acelp_sig_tbl` section of `brate`: the number of signalling bits and the index of the
/// first key. The reference scans off the table's end for a rate it does not hold.
fn acelp_signalling_section(brate: i32) -> Result<(i16, usize), CodecError> {
    let at = ACELP_SIG_TBL
        .iter()
        .position(|&entry| entry == brate)
        .ok_or(CodecError::Malformed(
            "bit rate not in the ACELP signalling table",
        ))?;
    let bits = ACELP_SIG_TBL
        .get(at + 1)
        .ok_or(CodecError::Malformed("ACELP signalling table truncated"))?;
    Ok((*bits as i16, at + 2))
}

/// The number of signalling bits and the index of `key` within the `acelp_sig_tbl` section of
/// `brate`.
fn acelp_signalling_index(brate: i32, key: i32) -> Result<(i16, u16), CodecError> {
    let (bits, start) = acelp_signalling_section(brate)?;
    let offset = ACELP_SIG_TBL[start..]
        .iter()
        .position(|&entry| entry == key)
        .ok_or(CodecError::Malformed(
            "signalling key not in the ACELP signalling table",
        ))?;
    Ok((bits, offset as u16))
}

/// Write the ACELP signalling index of `key` in the section of `brate` (`IND_ACELP_SIGNALLING`).
fn push_acelp_signalling(st: &mut EncoderState, brate: i32, key: i32) -> Result<(), CodecError> {
    let (bits, offset) = acelp_signalling_index(brate, key)?;
    push_indice(st, IND_ACELP_SIGNALLING, offset, bits);
    Ok(())
}

/// `IND_HQ_BWIDTH` for the band-width `bwidth` (2 bits: NB 0, WB 1, SWB 2, FB 3).
fn push_hq_bandwidth(st: &mut EncoderState, bwidth: i16) {
    let value = if sub(bwidth, NB) == 0 {
        0
    } else if sub(bwidth, WB) == 0 {
        1
    } else if sub(bwidth, SWB) == 0 {
        2
    } else {
        // FB
        3
    };
    push_indice(st, IND_HQ_BWIDTH, value, 2);
}

/// `IND_HQ_SWITCHING_FLG` (and the ACELP frame length when switching from ACELP).
fn push_hq_switching(st: &mut EncoderState) {
    if sub(st.last_core, ACELP_CORE) == 0 || sub(st.last_core, AMR_WB_CORE) == 0 {
        push_indice(st, IND_HQ_SWITCHING_FLG, 1, 1);
        // write ACELP L_frame info
        if sub(st.last_l_frame, L_FRAME) == 0 {
            push_indice(st, IND_LAST_L_FRAME, 0, 1);
        } else {
            push_indice(st, IND_LAST_L_FRAME, 1, 1);
        }
    } else {
        push_indice(st, IND_HQ_SWITCHING_FLG, 0, 1);
    }
}

/// `signalling_mode1_tcx20_enc`: the MODE1 TCX20 signalling; `push` writes the bits, otherwise
/// only the count is returned.
pub fn signalling_mode1_tcx20_enc(st: &mut EncoderState, push: bool) -> Result<i16, CodecError> {
    let mut num_bits: i16 = 0;

    // Use ACELP signaling for LR MDCT
    if l_sub(st.total_brate, i32::from(ACELP_16K40)) <= 0 {
        let key = sig2ind(LR_MDCT, st.bwidth, 0, 0);
        let (bits, offset) = acelp_signalling_index(st.total_brate, key)?;
        num_bits = add(num_bits, bits);
        if push {
            push_indice(st, IND_ACELP_SIGNALLING, offset, bits);
        }

        // HQ/TCX core switching flag
        num_bits = add(num_bits, 1);
        if push {
            push_indice(st, IND_MDCT_CORE, 1, 1);
        }
    } else {
        if l_sub(st.core_brate, ACELP_64K) <= 0 {
            // write ACELP/HQ core indication flag
            num_bits = add(num_bits, 1);
            if push {
                push_indice(st, IND_CORE, 1, 1);
            }
        }

        // HQ/TCX core switching flag
        num_bits = add(num_bits, 1);
        if push {
            push_indice(st, IND_MDCT_CORE, 1, 1);
        }

        num_bits = add(num_bits, 2);
        if push {
            // write band-width (needed for different I/O sampling rate support)
            push_hq_bandwidth(st, st.bwidth);
        }
    }

    Ok(num_bits)
}

/// `signalling_enc_fx`: write the signalling of the selected operating point into the indice list.
pub fn signalling_enc(
    st: &mut EncoderState,
    coder_type: i16,
    sharp_flag: i16,
) -> Result<(), CodecError> {
    if sub(st.mdct_sw, MODE2) == 0 {
        debug_assert!(st.tcxonly == 0);
        debug_assert!(st.core == HQ_CORE);

        push_next_indice(st, 1, 1); // TCX
        push_next_indice(st, 1, 1); // HQ_CORE

        // write ACELP->HQ core switching flag
        push_hq_switching(st);
        return Ok(());
    }

    if sub(st.core, ACELP_CORE) == 0 {
        if sub(st.ppp_mode, 1) == 0 || sub(st.nelp_mode, 1) == 0 {
            // 1 bit to distinguish between 2.8kbps PPP/NELP frame and SID frame
            push_indice(st, IND_CORE, 0, 1);
            // SC-VBR: 0 - PPP_NB, 1 - PPP_WB, 2 - NELP_NB, 3 - NELP_WB
            if sub(coder_type, VOICED) == 0 && sub(st.bwidth, NB) == 0 && sub(st.ppp_mode, 1) == 0 {
                push_indice(st, IND_PPP_NELP_MODE, 0, 2);
            } else if sub(coder_type, VOICED) == 0
                && sub(st.bwidth, NB) != 0
                && sub(st.ppp_mode, 1) == 0
            {
                push_indice(st, IND_PPP_NELP_MODE, 1, 2);
            } else if sub(coder_type, UNVOICED) == 0
                && sub(st.bwidth, NB) == 0
                && sub(st.nelp_mode, 1) == 0
            {
                push_indice(st, IND_PPP_NELP_MODE, 2, 2);
            } else if sub(coder_type, UNVOICED) == 0
                && sub(st.bwidth, NB) != 0
                && sub(st.nelp_mode, 1) == 0
            {
                push_indice(st, IND_PPP_NELP_MODE, 3, 2);
            }
        } else if l_sub(st.core_brate, i32::from(SID_2K40)) != 0
            && l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) != 0
        {
            // write the ACELP/HQ core selection bit
            if l_sub(st.total_brate, i32::from(ACELP_24K40)) >= 0 {
                push_indice(st, IND_CORE, 0, 1);
            }

            // the ACELP signalling index of the coder type, bandwidth and sharpening flag
            let key = sig2ind(coder_type, st.bwidth, sharp_flag, st.rf_mode);
            push_acelp_signalling(st, st.total_brate, key)?;
        }

        // write extension layer flag to distinguish between TBE (0) and BWE (1)
        if st.extl_brate > 0 {
            if sub(st.extl, WB_TBE) == 0 || sub(st.extl, SWB_TBE) == 0 || sub(st.extl, FB_TBE) == 0
            {
                push_indice(st, IND_BWE_FLAG, 0, 1);
            } else if sub(st.extl, WB_BWE) == 0
                || sub(st.extl, SWB_BWE) == 0
                || sub(st.extl, FB_BWE) == 0
            {
                push_indice(st, IND_BWE_FLAG, 1, 1);
            }
        }
    } else {
        // HQ core
        // write ACELP->HQ switching frame flag
        push_hq_switching(st);

        // HQ/TCX core switching flag
        push_indice(st, IND_MDCT_CORE, 0, 1);

        // Use ACELP signaling for LR MDCT
        if l_sub(st.total_brate, i32::from(ACELP_16K40)) <= 0 {
            let key = sig2ind(LR_MDCT, st.bwidth, 0, 0);
            push_acelp_signalling(st, st.total_brate, key)?;
        } else {
            if l_sub(st.core_brate, ACELP_64K) <= 0 {
                // write ACELP/HQ core indication flag
                push_indice(st, IND_CORE, 1, 1);
            }

            // write band-width (needed for different I/O sampling rate support)
            push_hq_bandwidth(st, st.bwidth);
        }
    }

    Ok(())
}

/// `signalling_enc_rf`: write the channel-aware partial copy of the frame `rf_fec_offset` frames
/// back (RF mode only) and shift the RF indices so the copy of frame n - offset is sent in frame n.
pub fn signalling_enc_rf(st: &mut EncoderState) -> Result<(), CodecError> {
    let offset = usize::try_from(st.rf_fec_offset)
        .ok()
        .filter(|&offset| offset + 1 < st.rf_indx_frametype.len())
        .ok_or(CodecError::Malformed("RF FEC offset out of range"))?;

    // write partial copy into bitstream
    if sub(st.rf_mode, 1) == 0 {
        enc_prm_rf(st, st.rf_indx_frametype[offset], st.rf_fec_offset)?;
        st.rf_indx_tbe_gain_fr[0] = st.rf_bwe_gain_fr_ind;
    }

    // Shift the RF indices such that the partial copy associated with the (n-fec_offset)th frame
    // is included in the bitstream in nth frame.
    let subframes = usize::try_from(st.nb_subfr).unwrap_or(0).min(5);
    for i in (0..=offset).rev() {
        // rf frame type
        st.rf_indx_frametype[i + 1] = st.rf_indx_frametype[i];
        // rf target bits buffer
        st.rf_targetbits_buff[i + 1] = st.rf_targetbits_buff[i];

        // lsf indx
        st.rf_indx_lsf[i + 1] = st.rf_indx_lsf[i];

        // ES pred energy
        st.rf_indx_es_pred[i + 1] = st.rf_indx_es_pred[i];

        // LTF mode, sfr params: pitch, fcb and gain
        for sfr in 0..subframes {
            st.rf_indx_ltf_mode[i + 1][sfr] = st.rf_indx_ltf_mode[i][sfr];
            st.rf_indx_pitch[i + 1][sfr] = st.rf_indx_pitch[i][sfr];
            st.rf_indx_fcb[i + 1][sfr] = st.rf_indx_fcb[i][sfr];
            st.rf_indx_gain[i + 1][sfr] = st.rf_indx_gain[i][sfr];
        }

        // shift the nelp indices
        st.rf_indx_nelp_i_g1[i + 1] = st.rf_indx_nelp_i_g1[i];
        st.rf_indx_nelp_i_g2[i + 1] = st.rf_indx_nelp_i_g2[i];
        st.rf_indx_nelp_fid[i + 1] = st.rf_indx_nelp_fid[i];

        // tbe gain Fr shift
        st.rf_indx_tbe_gain_fr[i + 1] = st.rf_indx_tbe_gain_fr[i];
        st.rf_clas[i + 1] = st.rf_clas[i];
        st.rf_gain_tcx[i + 1] = st.rf_gain_tcx[i];
        st.rf_tcxltp_param[i + 1] = st.rf_tcxltp_param[i];
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::{GENERIC, MODE1};

    fn fresh() -> Box<EncoderState> {
        Box::new(EncoderState::zeroed())
    }

    #[test]
    fn sig2ind_packs_the_four_fields_like_the_signalling_table() {
        // acelp_sig_tbl[2..4] at 7.2 kbit/s are SIG2IND(GENERIC, NB, 1, 0) and
        // SIG2IND(UNVOICED, NB, 0, 0) (rom_com_fx.c)
        assert_eq!(sig2ind(GENERIC, NB, 1, 0), 67);
        assert_eq!(sig2ind(UNVOICED, NB, 0, 0), 1);
        assert_eq!(
            sig2ind(GENERIC, WB, 1, 1),
            3 | (1 << 3) | (1 << 6) | (1 << 7)
        );
    }

    #[test]
    fn wb_below_9k6_selects_the_wb_bwe_without_extension_bits() {
        let mut st = fresh();
        st.bwidth = WB;
        st.total_brate = 8000;
        st.ini_frame = 1;
        let hq = decision_matrix_enc(&mut st, 0, 0, GENERIC, 1);
        assert_eq!(
            (st.core, st.extl, st.extl_brate, hq),
            (ACELP_CORE, WB_BWE, 0, -1)
        );
        assert_eq!(st.core_brate, 8000);
    }

    #[test]
    fn sid_frame_with_dtx_keeps_the_core_brate_and_clears_the_rf_mode() {
        let mut st = fresh();
        st.opt_dtx_on = 1;
        st.core_brate = i32::from(SID_2K40);
        st.input_fs = 32000;
        st.bwidth = SWB;
        st.rf_mode = 1;
        st.total_brate = 13200;
        decision_matrix_enc(&mut st, 0, 0, GENERIC, 1);
        assert_eq!((st.core, st.extl, st.rf_mode), (ACELP_CORE, SWB_CNG, 0));
        assert_eq!(st.core_brate, i32::from(SID_2K40));
    }

    #[test]
    fn the_first_frame_records_the_selection_as_the_last_one() {
        let mut st = fresh();
        st.bwidth = NB;
        st.total_brate = 7200;
        st.ini_frame = 0;
        st.last_core = 99;
        decision_matrix_enc(&mut st, 1, 0, GENERIC, 1);
        assert_eq!((st.core, st.last_core), (HQ_CORE, HQ_CORE));
        assert_eq!(st.last_core_brate, 7200);
    }

    #[test]
    fn a_rate_without_a_signalling_section_is_an_error_not_a_panic() {
        let mut st = fresh();
        st.mdct_sw = MODE1;
        st.core = ACELP_CORE;
        st.total_brate = 9600;
        st.core_brate = 9600;
        assert!(signalling_enc(&mut st, GENERIC, 0).is_err());
        st.core = crate::evs::cnst::TCX_20_CORE;
        assert!(signalling_mode1_tcx20_enc(&mut st, true).is_err());
    }

    #[test]
    fn generic_nb_at_7k2_writes_signalling_index_zero_in_four_bits() {
        let mut st = fresh();
        reset_for_test(&mut st);
        st.mdct_sw = MODE1;
        st.core = ACELP_CORE;
        st.total_brate = 7200;
        st.core_brate = 7200;
        st.bwidth = NB;
        assert!(signalling_enc(&mut st, GENERIC, 1).is_ok());
        let indice = &st.ind_list[usize::try_from(IND_ACELP_SIGNALLING).unwrap_or(0)];
        assert_eq!((indice.value, indice.nb_bits), (0, 4));
    }

    #[test]
    fn rf_offset_out_of_range_is_an_error() {
        let mut st = fresh();
        st.rf_fec_offset = 8;
        assert!(signalling_enc_rf(&mut st).is_err());
        st.rf_fec_offset = -1;
        assert!(signalling_enc_rf(&mut st).is_err());
    }

    fn reset_for_test(st: &mut EncoderState) {
        crate::evs::com::bitstream::reset_indices_enc(st);
    }
}
