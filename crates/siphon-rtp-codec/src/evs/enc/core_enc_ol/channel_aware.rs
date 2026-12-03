//! TS 26.442 `lib_enc/core_enc_ol.c`, the channel-aware (`-rf`) part of `core_encode_openloop`:
//! the partial copy of the frame that is sent `rf_fec_offset` frames later (TS 26.445 §5.8). It
//! quantises the LSFs of the frame (the ACELP frames with the 8 + 8 bit two stage VQ, the TCX
//! frames with the 5 + 4 + 4 bit TCX LPC quantiser), chooses the frame type of the partial copy
//! ([`bits_alloc_acelp_config_rf`], [`bits_alloc_tcx_config_rf`]) and for the ACELP frames encodes
//! the partial copy excitation (`coder_acelp_rf`).
//!
//! `Overflow` and `Carry`: nothing here reads them.

use crate::evs::cnst::{
    ACELP_CORE, ACELP_MODE_MAX, GENERIC, INACTIVE, LSF_GAP_FX, L_EXC_MEM, L_FRAME, L_FRAME16K, M,
    NUM_BITS_SHB_FRAMEGAIN, Q_SCALE, RF_NO_DATA, RF_TCXFD, RF_TCXTD1, RF_TCXTD2, TCXLPC_NUMBITS,
    TCX_20_CORE, UNVOICED, UNVOICED_TRANSITION, VOICED,
};
use crate::evs::com::int_lsp::int_lsp;
use crate::evs::com::lsf_tools::{
    e_lpc_lsf_lsp_conversion, lsf_stab, lsp2lsf, reorder_lsf, tcxlpc_get_cdk,
};
use crate::evs::com::tools::{maximum, minimum};
use crate::evs::com::v_sort::v_sort;
use crate::evs::enc::enc_gen_voic_rf::{coder_acelp_rf, RF_GENPRED, RF_NELP, RF_NOPRED};
use crate::evs::enc::lsf_msvq_ma_enc::q_lsf_tcxlpc;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::vlpc_1st_cod::vlpc_1st_cod;
use crate::evs::rom::{
    ACELP_GAINS_BITS, ACELP_GAINS_MODE, ACELP_LTF_BITS, ACELP_LTF_MODE, ACELP_LTP_BITS_SFR,
    ACELP_LTP_MODE, ACELP_NRG_BITS, ACELP_NRG_MODE, INTERPOL_FRAC_FX, LSF_Q_DIFF_CB_8B_RF,
};
use crate::itu::basic_ops::{abs_s, add, l_mac, l_mult, mult_r, shl, shr, sub};
use crate::itu::stl2009::mac_r;
use crate::CodecError;

use super::OpenLoopFrame;
use super::OpenLoopInput;

/// `RF_ALLPRED` = `ACELP_MODE_MAX`.
const RF_ALLPRED: i16 = ACELP_MODE_MAX;

/// What `core_encode_openloop` saves at its start for the partial copy: the old LSP / LSF, the
/// excitation memory (`exc_buf_rf`, the frame after it zeroed) and the synthesis memory
/// (`syn_buf_rf`, the first `M` samples), before the primary encoding changes any of them.
pub(super) struct RfBackup {
    pub lsp_old: [i16; M as usize],
    pub lsf_old: [i16; M as usize],
    pub exc_buf: [i16; L_EXC_MEM as usize + L_FRAME as usize + 1],
    pub syn_buf: [i16; M as usize + L_FRAME16K as usize + L_FRAME16K as usize / 2],
}

impl RfBackup {
    /// The copies `core_encode_openloop` takes of the encoder state on entry.
    pub(super) fn capture(st: &EncoderState) -> Self {
        let mut backup = Self {
            lsp_old: st.lsp_old,
            lsf_old: st.lsf_old,
            exc_buf: [0; L_EXC_MEM as usize + L_FRAME as usize + 1],
            syn_buf: [0; M as usize + L_FRAME16K as usize + L_FRAME16K as usize / 2],
        };
        backup.exc_buf[..L_EXC_MEM as usize].copy_from_slice(&st.lp_dmem.old_exc);
        backup.syn_buf[..M as usize].copy_from_slice(&st.lp_dmem.mem_syn);
        backup
    }
}

/// `closest_centroid_rf`: the index of the centroid of `quantizer` (`centroids` vectors of
/// `length` values) with the smallest weighted squared error to `data`, the first one on a tie.
pub fn closest_centroid_rf(
    data: &[i16],
    weights: &[i16],
    quantizer: &[i16],
    centroids: i16,
    length: i16,
    ind_vec: &mut i16,
) {
    *ind_vec = 0;
    let mut best_werr = i32::MAX;
    for i in 0..centroids {
        let mut werr: i32 = 0;
        let offset = usize::try_from(i32::from(i) * i32::from(length)).unwrap_or(0);
        for j in 0..usize::try_from(length).unwrap_or(0) {
            let tmp = sub(data[j], quantizer[offset + j]);
            let l_tmp = l_mult(tmp, tmp);
            werr = crate::evs::basop::madd_32_16(werr, l_tmp, weights[j]);
        }
        if werr < best_werr {
            *ind_vec = i;
            best_werr = werr;
        }
    }
}

/// `BITS_ALLOC_ACELP_config_rf`: the frame type of the ACELP partial copy (from the tilt of the
/// code, the pitch track and the coder type) and the bits it takes.
///
/// `tilt_code` are the `nb_subfr` tilt values of the primary frame, `pitch_buf` its four
/// floating pitch values.
pub fn bits_alloc_acelp_config_rf(
    coder_type: i16,
    tilt_code: &[i16],
    rf_frame_type: &mut i16,
    rf_target_bits: &mut i16,
    nb_subfr: i16,
    rf_fec_indicator: i16,
    pitch_buf: &[i16],
) {
    let mut en_partial_red = true;

    // Init
    *rf_target_bits = 0;

    // RF frame type selection: mean tilt code estimation
    let mean_tc = if sub(nb_subfr, 4) == 0 {
        // subframe 4 case
        let mut l_tmp = l_mult(tilt_code[0], 8192);
        l_tmp = l_mac(l_tmp, tilt_code[1], 8192);
        l_tmp = l_mac(l_tmp, tilt_code[2], 8192);
        mac_r(l_tmp, tilt_code[3], 8192) // mean_tc in Q15
    } else {
        // subframe 5 case
        let mut l_tmp = l_mult(tilt_code[0], 6554);
        l_tmp = l_mac(l_tmp, tilt_code[1], 6554);
        l_tmp = l_mac(l_tmp, tilt_code[2], 6554);
        l_tmp = l_mac(l_tmp, tilt_code[3], 6554);
        mac_r(l_tmp, tilt_code[4], 6554) // mean_tc in Q15
    };

    // Maximum tilt code estimation
    let mut max_tilt_code = tilt_code[0];
    maximum(tilt_code, nb_subfr, &mut max_tilt_code);

    // Minimum tilt code estimation (not used, as in the reference)
    let mut min_tilt_code = tilt_code[0];
    minimum(tilt_code, nb_subfr, &mut min_tilt_code);

    // Estimate the frame's criticality and decide whether to transmit partial redundancy
    // information
    let dpit1 = abs_s(sub(pitch_buf[1], pitch_buf[0]));
    let dpit2 = abs_s(sub(pitch_buf[2], pitch_buf[1]));
    let dpit3 = abs_s(sub(pitch_buf[3], pitch_buf[2]));

    // (`sub(x, 0) <= 0` of the reference is `x <= 0`)
    let steady = |limit: i16| dpit1 <= limit && dpit2 <= limit && dpit3 <= limit;
    // (both branches of the reference clear the flag, so the two conditions are one)
    let (voiced_limit, voiced_steady, generic_limit, generic_steady) =
        if sub(rf_fec_indicator, 1) == 0 {
            (
                15729, /* 0.48f Q15 */
                0, 15401, /* 0.47f Q15 */
                64,
            )
        } else {
            (
                15401, /* 0.47f Q15 */
                16, 14746, /* 0.45f Q15 */
                80,
            )
        };
    if (sub(max_tilt_code, voiced_limit) > 0
        && steady(voiced_steady)
        && sub(coder_type, VOICED) == 0)
        || (sub(max_tilt_code, generic_limit) > 0
            && steady(generic_steady)
            && sub(coder_type, GENERIC) == 0)
    {
        en_partial_red = false;
    }
    let _ = min_tilt_code;

    // Identify number of bits required as per rf frame type: rf_mode (1 bit), rf_fec_offset (2
    // bits), rf_frame_type (3 bits) and the LSF bits (8 + 8 bits)
    *rf_target_bits = add(*rf_target_bits, 1);
    *rf_target_bits = add(*rf_target_bits, 2);
    *rf_target_bits = add(*rf_target_bits, 3);
    *rf_target_bits = add(*rf_target_bits, 16);

    // Intialize the RF mode frame type to all-pred
    *rf_frame_type = RF_ALLPRED;

    if sub(coder_type, INACTIVE) == 0 || !en_partial_red {
        *rf_frame_type = RF_NO_DATA;
    } else if sub(coder_type, UNVOICED) == 0 || sub(coder_type, INACTIVE) == 0 {
        *rf_frame_type = RF_NELP;
    } else if sub(coder_type, GENERIC) == 0 && sub(max_tilt_code, 1638 /* 0.05f Q15 */) < 0 {
        *rf_frame_type = RF_NOPRED;
    } else if sub(coder_type, GENERIC) == 0 && sub(mean_tc, 9830 /* 0.3f Q15 */) < 0 {
        *rf_frame_type = RF_GENPRED;
    }

    let frame_type = usize::try_from(*rf_frame_type).unwrap_or(0);
    let nrg_mode = ACELP_NRG_MODE[1][1][frame_type] as usize;
    let ltf_mode = ACELP_LTF_MODE[1][1][frame_type] as usize;
    let ltp_mode = ACELP_LTP_MODE[1][1][frame_type] as usize;
    let gains_mode = ACELP_GAINS_MODE[1][1][frame_type] as usize;

    // Number of RF bits for different RF coder types
    let ltp_bits: i16 = ACELP_LTP_BITS_SFR[ltp_mode][..4].iter().sum();
    let bits = match *rf_frame_type {
        RF_ALLPRED => {
            // Es_pred bits 3 bits, LTF: 1, pitch: 8,5,5,5, FCB: 0, gain: 7,0,7,0, Diff GFr: 4
            ACELP_NRG_BITS[nrg_mode]
                + ACELP_LTF_BITS[ltf_mode]
                + ltp_bits
                + ACELP_GAINS_BITS[gains_mode]
                + ACELP_GAINS_BITS[gains_mode]
                + 2 // 2 bits for PartialCopy GainFrame
        }
        RF_NOPRED => {
            // Es_pred bits 3 bits, LTF: 0, pitch: 0, FCB: 7,7,7,7, gain: 6,0,6,0, Diff GFr: 2
            ACELP_NRG_BITS[nrg_mode]
                + ACELP_LTF_BITS[ltf_mode]
                + 28
                + ACELP_GAINS_BITS[gains_mode]
                + ACELP_GAINS_BITS[gains_mode]
                + 2 // 2 bits for PartialCopy GainFrame
        }
        RF_GENPRED => {
            // Es_pred bits 3 bits, LTF: 0, pitch: 8,0,8,0, FCB: 6,7,5,5, gain: 5,0,5,0, Diff
            // GFr: 0
            ACELP_NRG_BITS[nrg_mode]
                + ACELP_LTF_BITS[ltf_mode]
                + ltp_bits
                + 14
                + ACELP_GAINS_BITS[gains_mode]
                + ACELP_GAINS_BITS[gains_mode]
                + 2 // 2 bits for PartialCopy GainFrame
        }
        // gain: 19, Diff GFr: 5
        RF_NELP => 19 + NUM_BITS_SHB_FRAMEGAIN,
        RF_NO_DATA => {
            *rf_target_bits = 6;
            return;
        }
        // the reference asserts that the frame type is one of the ACELP partial copy types
        _ => return,
    };
    *rf_target_bits = rf_target_bits.wrapping_add(bits);
}

/// `BITS_ALLOC_TCX_config_rf`: the frame type of the TCX partial copy (frequency domain
/// concealment or one of the two time domain ones) and the bits it takes.
pub fn bits_alloc_tcx_config_rf(
    rf_frame_type: &mut i16,
    rf_target_bits: &mut i16,
    plc_mode: i16,
    coder_type: i16,
    last_core: i16,
    td_mode: i16,
) {
    // Init: rf_mode + rf_fec_offset + rf_frame_type
    let mut bits: i16 = 1 + 2 + 3;

    if sub(coder_type, INACTIVE) == 0 || sub(last_core, ACELP_CORE) == 0 {
        *rf_frame_type = RF_NO_DATA;
    } else {
        // classification
        bits = add(bits, 2);

        if plc_mode != 0 {
            // TCX global gain = 7 bits
            bits = add(bits, 7);
            *rf_frame_type = RF_TCXFD;
        } else {
            // pitch and gain: LTP data
            bits = add(bits, 9);
            *rf_frame_type = if td_mode != 0 { RF_TCXTD2 } else { RF_TCXTD1 };
        }

        if sub(*rf_frame_type, RF_TCXFD) == 0 {
            // TCXFD: LSF bits 5 + 4 + 4 bits, only embed LSF for FD concealment
            bits = add(bits, TCXLPC_NUMBITS);
        }
    }

    *rf_target_bits = bits;
}

/// The "Channel-aware mode - encode partial copy" of `core_encode_openloop`, run after the
/// primary frame's parameters are written (`rf_mode == 1`): the partial copy of this frame is
/// stored in the `rf_indx_*` buffers at index 0 and sent `rf_fec_offset` frames later.
///
/// `backup` is what the function saved on entry, `frame` its locals (`xsf`, the TCX LPC
/// quantisation of the frame, the core parameters, the memory of the LSF quantiser) and
/// `pitch_buf` the pitch values the primary ACELP frame produced.
pub(super) fn encode_partial_copy(
    st: &mut EncoderState,
    input: &OpenLoopInput<'_>,
    frame: &mut OpenLoopFrame,
    backup: &mut RfBackup,
    pitch_buf: &[i16],
) -> Result<(), CodecError> {
    let (coder_type, q_new, shift) = (input.coder_type, input.q_new, input.shift);
    let mut lsf_q_rf = [0i16; M as usize + 1];

    if sub(st.core, ACELP_CORE) == 0 {
        let mut lsf_uq_rf = [0i16; M as usize + 1];
        let mut w_rf = [0i16; M as usize + 1];
        let mut lsf_q_1st_rf = [0i16; M as usize + 1];
        let mut lsf_q_d_rf = [0i16; M as usize + 1];

        // convert LSPs to LP coefficients: lsp_new Q15 to lsf_uq_rf Qx2.56
        lsp2lsf(input.lsp_new, &mut lsf_uq_rf, M, st.sr_core);

        // first stage VQ, 8 bits; reuse TCX high rate codebook
        st.rf_indx_lsf[0][0] = vlpc_1st_cod(&lsf_uq_rf, &mut lsf_q_1st_rf, &mut w_rf, st.rf_mode);
        for i in 0..M as usize {
            // input value is in Qx2.56, convert to Q6 to match table, quantizer table kept at Q6
            // to avoid losing precision; assume this difference data max range can be
            // represented by Q6
            lsf_q_d_rf[i] = shl(mult_r(sub(lsf_uq_rf[i], lsf_q_1st_rf[i]), 25600), 5);
        }

        // second stage vq: lsf_q_d_rf in Q6, quantization index in Q0
        closest_centroid_rf(
            &lsf_q_d_rf,
            &w_rf,
            &LSF_Q_DIFF_CB_8B_RF,
            1 << 8,
            M,
            &mut st.rf_indx_lsf[0][1],
        );

        // quantized lsf from two stages
        let at = usize::try_from(st.rf_indx_lsf[0][1]).unwrap_or(0) * M as usize;
        for i in 0..M as usize {
            // quantized lsf_q_d_rf in Q6, brought to Qx2.56 for the addition
            let tmp = LSF_Q_DIFF_CB_8B_RF[i + at];
            let tmp = shr(mult_r(tmp, 20972), 4);
            lsf_q_rf[i] = add(lsf_q_1st_rf[i], tmp);
        }

        v_sort(&mut lsf_q_rf, 0, M - 1);
        reorder_lsf(&mut lsf_q_rf, LSF_GAP_FX, M, st.sr_core);
    } else {
        // Quantize
        let rf_tcx_lpc_cdk = tcxlpc_get_cdk(GENERIC);
        let rf_mem_ma = frame.rf_mem_ma;
        q_lsf_tcxlpc(
            &mut frame.xsf,
            &mut frame.lsf_tcx_q,
            Some(&mut frame.lspq_ind),
            &mut frame.param_lpc,
            M,
            i16::from(st.narrow_band),
            rf_tcx_lpc_cdk,
            &rf_mem_ma,
            GENERIC,
            &st.bin_e,
            add(q_new, Q_SCALE - 2),
        )?;

        // VQ, 5+4+4 bits; reuse TCX low rate codebook
        st.rf_indx_lsf[0][0] = frame.param_lpc[1];
        st.rf_indx_lsf[0][1] = frame.param_lpc[2];
        st.rf_indx_lsf[0][2] = frame.param_lpc[3];
    }

    if sub(st.core, ACELP_CORE) == 0 {
        // current n-th ACELP frame and its corresponding partial copy
        let mut lsp_q_rf = [0i16; M as usize];
        let mut aq_rf = [0i16; 4 * (M as usize + 1)];

        // lsf_q_rf in Qx2.56 to lsp_q_rf in Q15
        e_lpc_lsf_lsp_conversion(&lsf_q_rf, &mut lsp_q_rf, M);

        // Interpolate LSPs and convert to LPC
        int_lsp(
            st.l_frame,
            &backup.lsp_old,
            &lsp_q_rf,
            &mut aq_rf,
            M,
            &INTERPOL_FRAC_FX,
            0,
        );

        // stability estimation (Q15)
        let stab_fac_rf = lsf_stab(&lsf_q_rf, &backup.lsf_old, 0, st.l_frame);

        // Configure partial copy estimation of the current n-th frame to be packed in future with
        // n+fec_offset frame: o: rf_frame_type, o: rf_target_bits
        let rf_tilt_buf = st.rf_tilt_buf;
        let (mut rf_frame_type, mut rf_target_bits) = (st.rf_frame_type, st.rf_target_bits);
        bits_alloc_acelp_config_rf(
            coder_type,
            &rf_tilt_buf,
            &mut rf_frame_type,
            &mut rf_target_bits,
            st.nb_subfr,
            st.rf_fec_indicator,
            pitch_buf,
        );
        st.rf_frame_type = rf_frame_type;
        st.rf_target_bits = rf_target_bits;

        // RF frame type in the buffer
        st.rf_indx_frametype[0] = st.rf_frame_type;
        st.rf_targetbits_buff[0] = st.rf_target_bits;

        if sub(st.rf_frame_type, RF_NO_DATA) != 0 {
            // coder_acelp_rf does the partial copy encoding based on the rf frame type chosen for
            // the RF encoding
            coder_acelp_rf(
                st,
                coder_type,
                input.aw,
                &aq_rf,
                input.voicing,
                input.pitch,
                stab_fac_rf,
                st.rf_target_bits,
                st.rf_frame_type,
                &mut backup.exc_buf,
                &mut backup.syn_buf,
                q_new,
                shift,
            )?;
        }
    } else {
        encode_tcx_partial_copy(st, input, frame);
    }
    Ok(())
}

/// The TCX20 half of the partial copy encoding: the gain and class of the frame, the concealment
/// decision (frequency domain, or the time domain with or without the gain drop of the frame) and
/// the bits of the partial copy.
fn encode_tcx_partial_copy(
    st: &mut EncoderState,
    input: &OpenLoopInput<'_>,
    frame: &OpenLoopFrame,
) {
    let coder_type = input.coder_type;
    st.rf_clas[0] = st.clas;
    st.rf_gain_tcx[0] = frame.param_core[0];

    // attenuate somewhat the gain for onset when the correlation with previous frame is too low:
    // avoid preecho
    let tmp = mult_r(shl(st.rf_gain_tcx[1], 1), 26214 /* 0.8f Q15 */);

    if st.rf_gain_tcx[1] != 0
        && sub(st.rf_gain_tcx[0], tmp) > 0
        && sub(st.tcxltp_gain, 6554 /* 0.2 Q15 */) <= 0
    {
        st.rf_gain_tcx[0] = tmp;
        if sub(tmp, 127) > 0 {
            st.rf_gain_tcx[0] = 127;
        }
    }

    // get concealment decision
    let tns_active = st.tcx_cfg.f_is_tns_allowed & st.f_use_tns[0];
    let mut rf_plc_mode: i16 = 0;
    if sub(st.core, TCX_20_CORE) == 0
        && sub(st.last_core, TCX_20_CORE) == 0
        && sub(st.rf_second_last_core, TCX_20_CORE) == 0
        && (sub(st.tcxltp_pitch_int, shr(st.l_frame, 1)) <= 0
            || sub(st.tcxltp_gain, 13107 /* 0.4f Q15 */) <= 0)
        && sub(st.tcxltp_pitch_int, st.rf_tcxltp_pitch_int_past) == 0
        && st.rf_last_tns_active == 0
        && st.rf_second_last_tns_active == 0
        && tns_active == 0
    {
        rf_plc_mode = 1;
    } else if st.last_core != 0
        && (sub(st.clas, UNVOICED_TRANSITION) <= 0
            || sub(st.last_clas, UNVOICED_TRANSITION) <= 0
            || sub(st.tcxltp_gain, 13107 /* 0.4f Q15 */) <= 0)
        && sub(st.last_core, -1) != 0
    {
        rf_plc_mode = st.last_core;
    }

    // call TD1 when the gain drop compare to previous frame
    let td_mode: i16 = if rf_plc_mode == 0
        && st.rf_gain_tcx[1] != 0
        && ((st
            .transient_detection
            .transient_detector
            .b_is_attack_present
            != 0
            && sub(
                st.rf_gain_tcx[0],
                mult_r(st.rf_gain_tcx[1], 31785 /* 0.97f Q15 */),
            ) < 0)
            || sub(
                st.rf_gain_tcx[0],
                mult_r(st.rf_gain_tcx[1], 29491 /* 0.90f Q15 */),
            ) < 0)
    {
        0
    } else {
        1
    };

    // updates
    st.rf_tcxltp_pitch_int_past = st.tcxltp_pitch_int;
    st.rf_second_last_tns_active = st.rf_last_tns_active;
    st.rf_last_tns_active = i16::from(tns_active);
    st.rf_second_last_core = st.last_core;

    st.rf_tcxltp_param[0] = st.tcxltp_param[1];

    // Configure partial copy estimation of the current n-th frame to be packed in future with
    // n+fec_offset frame: o: rf_frame_type, o: rf_target_bits
    let (mut rf_frame_type, mut rf_target_bits) = (st.rf_frame_type, st.rf_target_bits);
    bits_alloc_tcx_config_rf(
        &mut rf_frame_type,
        &mut rf_target_bits,
        rf_plc_mode,
        coder_type,
        st.last_core,
        td_mode,
    );
    st.rf_frame_type = rf_frame_type;
    st.rf_target_bits = rf_target_bits;

    // RF frame type in the buffer
    st.rf_indx_frametype[0] = st.rf_frame_type;
    st.rf_targetbits_buff[0] = st.rf_target_bits;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closest_centroid_rf_finds_the_codebook_row_and_keeps_the_first_of_a_tie() {
        let weights = [1000i16; 16];
        let mut index = -1;
        let row = &LSF_Q_DIFF_CB_8B_RF[77 * 16..78 * 16];
        closest_centroid_rf(row, &weights, &LSF_Q_DIFF_CB_8B_RF, 256, 16, &mut index);
        assert_eq!(index, 77);
        // a codebook of two equal rows: the first wins
        let quantizer = [5i16; 32];
        closest_centroid_rf(&[5; 16], &weights, &quantizer, 2, 16, &mut index);
        assert_eq!(index, 0);
    }

    #[test]
    fn the_tcx_partial_copy_picks_its_type_and_bits() {
        let (mut frame_type, mut bits) = (0, 0);
        // frequency domain concealment: header 6 + class 2 + gain 7 + LSF 13
        bits_alloc_tcx_config_rf(&mut frame_type, &mut bits, 1, GENERIC, TCX_20_CORE, 1);
        assert_eq!((frame_type, bits), (RF_TCXFD, 28));
        // time domain: header 6 + class 2 + LTP 9, TD1 or TD2 by the gain drop decision
        bits_alloc_tcx_config_rf(&mut frame_type, &mut bits, 0, GENERIC, TCX_20_CORE, 0);
        assert_eq!((frame_type, bits), (RF_TCXTD1, 17));
        bits_alloc_tcx_config_rf(&mut frame_type, &mut bits, 0, GENERIC, TCX_20_CORE, 1);
        assert_eq!((frame_type, bits), (RF_TCXTD2, 17));
        // no data after an ACELP frame or for an inactive one
        bits_alloc_tcx_config_rf(&mut frame_type, &mut bits, 1, GENERIC, ACELP_CORE, 1);
        assert_eq!((frame_type, bits), (RF_NO_DATA, 6));
        bits_alloc_tcx_config_rf(&mut frame_type, &mut bits, 1, INACTIVE, TCX_20_CORE, 1);
        assert_eq!((frame_type, bits), (RF_NO_DATA, 6));
    }

    #[test]
    fn the_acelp_partial_copy_type_follows_the_coder_type_and_the_tilt() {
        let (mut frame_type, mut bits) = (0, 0);
        let pitch = [4000i16, 4100, 4200, 4300];
        let low_tilt = [100i16; 5];
        bits_alloc_acelp_config_rf(
            INACTIVE,
            &low_tilt,
            &mut frame_type,
            &mut bits,
            4,
            1,
            &pitch,
        );
        assert_eq!((frame_type, bits), (RF_NO_DATA, 6));
        bits_alloc_acelp_config_rf(
            UNVOICED,
            &low_tilt,
            &mut frame_type,
            &mut bits,
            4,
            1,
            &pitch,
        );
        assert_eq!(
            (frame_type, bits),
            (RF_NELP, 22 + 19 + NUM_BITS_SHB_FRAMEGAIN)
        );
        // a generic frame with a very low tilt needs no prediction, a stable high-tilt one no copy
        bits_alloc_acelp_config_rf(GENERIC, &low_tilt, &mut frame_type, &mut bits, 4, 1, &pitch);
        assert_eq!(frame_type, RF_NOPRED);
        bits_alloc_acelp_config_rf(
            GENERIC,
            &[20000; 5],
            &mut frame_type,
            &mut bits,
            4,
            1,
            &[4000; 4],
        );
        assert_eq!(frame_type, RF_NO_DATA);
    }
}
