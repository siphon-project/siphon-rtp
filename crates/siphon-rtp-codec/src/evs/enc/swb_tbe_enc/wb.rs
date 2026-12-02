//! TS 26.442 `lib_enc/swb_tbe_enc_fx.c`: the WB TBE encoder (`wb_tbe_enc_fx`; TS 26.445 §5.2.3.1).
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use super::gain::{estimate_shb_frame_gain, estimate_shb_gain_shape, pow_off_pk, SHB_OVERLAP_LEN};
use super::memory::{find_max_mem_wb_enc, rescale_gen_wb_mem_enc};
use super::quant_gain::{closest_centroid, quantize_shb_framegain, quantize_shb_subgains};
use crate::evs::basop::{mult_32_16, mult_32_32};
use crate::evs::cnst::{
    IND_SHB_LSF, IND_UV_FLAG, LPC_SHB_ORDER_LBR_WB, LPC_SHB_ORDER_WB, L_FRAME, L_SUBFR16K, MODE2,
    NB_SUBFR, NB_SUBFR16K, NL_BUFF_OFFSET, NUM_BITS_LBR_WB_LSF, NUM_BITS_WB_LSF, NUM_SHB_SUBFR,
    RECIP_ROOT_EIGHT_FX, UNVOICED, UNVOICED_CLAS, VOICED, WB_BWE, WB_TBE, WB_TBE_0K35, WB_TBE_1K05,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::lpc_tools::{autocorr, e_lpc_lev_dur};
use crate::evs::com::lsf_tools::{lpc2lsp, lsp2lpc, lsp_weights};
use crate::evs::com::swb_tbe_com::{gen_shaped_wb_excitation, scale_shaped_shb};
use crate::evs::com::tools::{root_a, root_a_over_b, scale_sig, set16};
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    LBR_WB_BWE_LSFVQ_CBOOK_2BIT_FX, LPC_WEIGHTS_FX, OLA_WIN_SHB_SWITCH_FOLD_FX, SUBWIN_WB_FX,
    WAC_H, WAC_L, WB_BWE_LSFVQ_CBOOK_8BIT_FX, WINDOW_WB_FX, WIN_LPC_HB_WB_FX,
};
use crate::itu::basic_ops::{
    add, div_s, extract_h, l_abs, l_add, l_deposit_h, l_mac, l_mult, l_negate, l_shl, l_shr, l_sub,
    mult_r, negate, norm_l, norm_s, round_word, shr, sub,
};
use crate::itu::oper_32b::{l_extract, mpy_32, mpy_32_16};
use crate::itu::stl2009::{l_mac0, l_mult0, mac_r, shl_r};

/// `WBTBE_LOOK_LSUFBR_5_OVER_16` = `(L_LOOK_12k8 + L_SUBFR) * 5 / 16`: the past high-band speech.
const LOOK_5_OVER_16: usize = 55;
/// `(L_LOOK_12k8 + L_SUBFR + L_FRAME) * 5 / 16`: the high-band speech buffer.
const OLD_SPEECH_LENGTH: usize = 135;
/// `WBTBE_LSUBFR_5_OVER_16 + WBTBE_ANA_ALIGNDELAY` = `L_SUBFR * 5 / 16 - (L_SHB_LAHEAD / 4 + 5)`:
/// where the frame the gains are measured on starts in the buffer.
const FRAME_AT: usize = 10;
/// `L_FRAME16k / 4`: the high-band target of one frame.
const HB_FRAME: usize = 80;
/// `L_SHB_LAHEAD / 4`
const LOOKAHEAD: usize = 5;
/// `WBTBE_LPCWIN_LENGTH`
const LPC_WINDOW: i16 = 134;

/// The WB TBE LPC analysis and quantisation: from the 6 to 8 kHz target in `hb_old_speech` the
/// 6th order (4th at 0.35 kbit/s and in the RF frames) LPC `lpc_wb` (Q12) of the quantised LSPs,
/// pushing the LSF index. Returns the smallest spacing of the unquantised 6th order LSPs.
fn wb_tbe_enc_lpc(
    st: &mut EncoderState,
    hb_old_speech: &[i16; OLD_SPEECH_LENGTH],
    lpc_wb: &mut [i16; LPC_SHB_ORDER_WB as usize + 1],
) -> i16 {
    let order = LPC_SHB_ORDER_WB as usize;
    let mut r_h = [0i16; LPC_SHB_ORDER_WB as usize + 2];
    let mut r_l = [0i16; LPC_SHB_ORDER_WB as usize + 2];
    let mut q_r: i16 = 0;
    let mut leps_p = [0i32; LPC_SHB_ORDER_WB as usize + 1];
    let mut lpc_wb_temp = [0i16; LPC_SHB_ORDER_WB as usize + 1];
    let mut lpc_wb_32 = [0i32; LPC_SHB_ORDER_WB as usize + 1];
    let mut lsp_wb = [0i16; LPC_SHB_ORDER_WB as usize];
    let mut weights_lsp = [32767i16, 32767, 0, 0, 0, 0];
    let mut lsp_wb_temp = [0i16; LPC_SHB_ORDER_WB as usize];
    let mut q_out: i16 = 0;

    autocorr(
        hb_old_speech,
        LPC_SHB_ORDER_WB + 1,
        &mut r_h,
        &mut r_l,
        &mut q_r,
        LPC_WINDOW,
        &WIN_LPC_HB_WB_FX,
        0,
        1,
    );
    e_lpc_lev_dur(
        &r_h,
        &r_l,
        &mut lpc_wb_temp,
        Some(&mut leps_p),
        LPC_SHB_ORDER_WB,
        None,
    );
    let shift = sub(norm_s(lpc_wb_temp[0]), 2);
    scale_sig(&mut lpc_wb_temp, LPC_SHB_ORDER_WB + 1, shift);

    // convert into LSPs and calculate the spacing
    for i in 0..=order {
        lpc_wb_32[i] = l_negate(l_shr(l_deposit_h(lpc_wb_temp[i]), 1));
    }
    lpc2lsp(
        &lpc_wb_32[1..],
        &mut lsp_wb_temp,
        &st.prev_lsp_wb_temp,
        LPC_SHB_ORDER_WB,
    );
    st.prev_lsp_wb_temp = lsp_wb_temp;
    let mut lsp_spacing = lsp_wb_temp[0];
    for i in 1..order {
        let tmp = sub(lsp_wb_temp[i], lsp_wb_temp[i - 1]);
        lsp_spacing = lsp_spacing.min(tmp);
    }

    // spectral smoothing of the autocorrelation coefficients
    for i in 1..=order {
        let l_tmp = mpy_32(r_h[i], r_l[i], WAC_H[i - 1], WAC_L[i - 1]);
        (r_h[i], r_l[i]) = l_extract(l_tmp);
    }
    r_l[0] = r_l[0].max(1);

    if sub(st.rf_mode, 1) == 0 || st.extl_brate == i32::from(WB_TBE_0K35) {
        let low = LPC_SHB_ORDER_LBR_WB as usize;
        e_lpc_lev_dur(
            &r_h,
            &r_l,
            lpc_wb,
            Some(&mut leps_p),
            LPC_SHB_ORDER_LBR_WB,
            None,
        );
        let shift = sub(norm_s(lpc_wb[0]), 2);
        scale_sig(lpc_wb, LPC_SHB_ORDER_LBR_WB + 1, shift);
        // expand the bandwidth of the LP coefficients
        for i in 0..=low {
            lpc_wb[i] = mult_r(lpc_wb[i], LPC_WEIGHTS_FX[i]);
        }
        // convert into LSPs and calculate the weights
        for i in 0..=low {
            lpc_wb_32[i] = l_negate(l_shr(l_deposit_h(lpc_wb[i]), 1)); // Q27
        }
        lpc2lsp(
            &lpc_wb_32[1..],
            &mut lsp_wb,
            &st.prev_lsp_wb,
            LPC_SHB_ORDER_LBR_WB,
        );
        st.prev_lsp_wb[..low].copy_from_slice(&lsp_wb[..low]);
        lsp_weights(&lsp_wb, &mut weights_lsp, LPC_SHB_ORDER_LBR_WB, &mut q_out);
        // quantisation of the LSFs
        let index = closest_centroid(
            &lsp_wb,
            &weights_lsp,
            &LBR_WB_BWE_LSFVQ_CBOOK_2BIT_FX,
            4,
            LPC_SHB_ORDER_LBR_WB,
        );
        if sub(st.codec_mode, MODE2) == 0 {
            st.lsf_wb = index;
        } else {
            push_indice(st, IND_SHB_LSF, index as u16, NUM_BITS_LBR_WB_LSF);
        }
        let at = index as usize * low;
        lsp_wb[..low].copy_from_slice(&LBR_WB_BWE_LSFVQ_CBOOK_2BIT_FX[at..at + low]);
        lsp2lpc(
            &mut lpc_wb[1..],
            &lsp_wb,
            &st.prev_lpc_wb,
            LPC_SHB_ORDER_LBR_WB,
        );
        set16(
            &mut lpc_wb[low + 1..],
            0,
            LPC_SHB_ORDER_WB - LPC_SHB_ORDER_LBR_WB,
        );
        st.prev_lpc_wb.copy_from_slice(&lpc_wb[1..=order]);
        for value in &mut lpc_wb[1..=low] {
            *value = negate(*value);
        }
        lpc_wb[0] = 4096;
    } else {
        // 13.2 kbit/s
        e_lpc_lev_dur(
            &r_h,
            &r_l,
            lpc_wb,
            Some(&mut leps_p),
            LPC_SHB_ORDER_WB,
            None,
        );
        let shift = sub(norm_s(lpc_wb[0]), 2);
        scale_sig(lpc_wb, LPC_SHB_ORDER_WB + 1, shift);
        for i in 0..=order {
            lpc_wb[i] = mult_r(lpc_wb[i], LPC_WEIGHTS_FX[i]);
        }
        for i in 0..=order {
            lpc_wb_32[i] = l_negate(l_shr(l_deposit_h(lpc_wb[i]), 1)); // Q27
        }
        lpc2lsp(
            &lpc_wb_32[1..],
            &mut lsp_wb,
            &st.prev_lsp_wb,
            LPC_SHB_ORDER_WB,
        );
        st.prev_lsp_wb = lsp_wb;
        lsp_weights(&lsp_wb, &mut weights_lsp, LPC_SHB_ORDER_WB, &mut q_out);
        let index = closest_centroid(
            &lsp_wb,
            &weights_lsp,
            &WB_BWE_LSFVQ_CBOOK_8BIT_FX,
            256,
            LPC_SHB_ORDER_WB,
        );
        if sub(st.codec_mode, MODE2) == 0 {
            st.lsf_wb = index;
        } else {
            push_indice(st, IND_SHB_LSF, index as u16, NUM_BITS_WB_LSF);
        }
        let at = index as usize * order;
        lsp_wb.copy_from_slice(&WB_BWE_LSFVQ_CBOOK_8BIT_FX[at..at + order]);
        lsp2lpc(&mut lpc_wb[1..], &lsp_wb, &st.prev_lpc_wb, LPC_SHB_ORDER_WB);
        st.prev_lpc_wb.copy_from_slice(&lpc_wb[1..=order]);
        for value in &mut lpc_wb[1..=order] {
            *value = negate(*value);
        }
        lpc_wb[0] = 4096;
    }
    lsp_spacing
}

/// `temp_wb_fac`: the log ratio `ln(gain / previous_gain)` (Q10 after the `22713` scaling) of two
/// gains, 0 when either is zero.
fn log_gain_ratio(gain: i16, previous: i16) -> i16 {
    if gain != 0 && previous != 0 {
        let exp = norm_s(previous);
        let tmp = div_s(crate::itu::basic_ops::shl(1, sub(14, exp)), previous);
        let l_tmp = l_mult(gain, tmp); // Q(30 - exp)
        let exp1 = norm_l(l_tmp);
        let frac = log2_norm_lc(l_shl(l_tmp, exp1));
        let exp1 = sub(exp, exp1);
        let l_tmp = mpy_32_16(exp1, frac, 22713);
        round_word(l_shl(l_tmp, 10))
    } else {
        0
    }
}

/// The smoothing of the four WB TBE gain shapes towards the previous frame's last one, by the
/// feedback factor from the gains' log ratios; updates `prev_wb_gain_shape`.
fn wb_tbe_enc_smooth_gain_shape(st: &mut EncoderState, gain_shape: &mut [i16]) {
    let mut temp_wb_fac = log_gain_ratio(gain_shape[0], st.prev_wb_gain_shape);
    let mut l_feedback = l_mult0(temp_wb_fac, temp_wb_fac);
    for i in 1..(NUM_SHB_SUBFR / 4) as usize {
        temp_wb_fac = log_gain_ratio(gain_shape[i], gain_shape[i - 1]);
        l_feedback = l_mac(l_feedback, temp_wb_fac, temp_wb_fac);
    }
    let mut l_tmp = l_add(l_shr(l_feedback, 1), 1 << 21); // Q30
    let feedback = if l_tmp != 0 {
        let mut exp = norm_l(l_tmp);
        let tmp = extract_h(l_shl(l_tmp, exp));
        exp = sub(sub(30, exp), 21);
        let tmp = div_s(16384, tmp); // Q(15 + exp)
        l_tmp = l_shr(l_mult(13107, tmp), exp); // Q31
        round_word(l_tmp) // Q15
    } else {
        8738 // Q15
    };
    temp_wb_fac = st.prev_wb_gain_shape;
    for i in 0..(NUM_SHB_SUBFR / 4) as usize {
        gain_shape[i] = add(
            mult_r(sub(32767, feedback), gain_shape[i]),
            mult_r(feedback, temp_wb_fac),
        );
        temp_wb_fac = gain_shape[i];
    }
    st.prev_wb_gain_shape = gain_shape[(shr(NUM_SHB_SUBFR, 2) - 1) as usize];
}

/// `wb_tbe_enc_fx`: the WB TBE encoder. From the 6 to 8 kHz target `hb_speech` (80 samples at
/// 16 kHz / 4, Q-1) and the extended excitation `bwe_exc_extended` (640 samples, Q`2 * q_new`) it
/// codes the LSFs, the sub-frame gains and the frame gain of the high band into the list of
/// indices, keeping the synthesis state in `st`. `voice_factors` has five entries, `pitch_buf` four
/// (Q6) and `voicing` three (Q15).
pub fn wb_tbe_enc(
    st: &mut EncoderState,
    coder_type: i16,
    hb_speech: &[i16],
    bwe_exc_extended: &[i32],
    q_new: i16,
    voice_factors: &[i16],
    pitch_buf: &[i16],
    voicing: &[i16],
) {
    let mut hb_old_speech = [0i16; OLD_SPEECH_LENGTH];
    let mut bwe_exc_extended_16 = [0i16; 640 + NL_BUFF_OFFSET as usize];
    let mut shaped_wb_excitation = [0i16; (320 + 20) / 4];
    let mut exc4k_whtnd = [0i16; 320 / 4];
    let mut gain_shape = [0i16; NUM_SHB_SUBFR as usize];
    let mut lpc_wb = [0i16; LPC_SHB_ORDER_WB as usize + 1];
    let q_ns: i16 = -1;
    let mut dummy: i16 = 0;
    let mut vf_modified = [0i16; NB_SUBFR16K as usize];

    hb_old_speech[..LOOK_5_OVER_16].copy_from_slice(&st.old_speech_wb);
    hb_old_speech[LOOK_5_OVER_16..LOOK_5_OVER_16 + HB_FRAME]
        .copy_from_slice(&hb_speech[..HB_FRAME]);
    st.old_speech_wb
        .copy_from_slice(&hb_old_speech[HB_FRAME..HB_FRAME + LOOK_5_OVER_16]);

    if (sub(st.last_extl, WB_TBE) != 0 && sub(st.last_extl, WB_BWE) != 0)
        && (sub(st.clas, UNVOICED_CLAS) == 0
            || (sub(voicing[0], 16384) < 0
                && sub(voicing[1], 16384) < 0
                && sub(voicing[2], 16384) < 0))
        && st.igf == 0
    {
        // in case of unvoiced signals after switching cores, back-propagate the target signal
        hb_old_speech[..LOOK_5_OVER_16].copy_from_slice(&hb_speech[..LOOK_5_OVER_16]);
        let mut i = LOOK_5_OVER_16;
        let mut j = 0usize;
        while j < L_SUBFR16K as usize {
            let l_tmp = l_mult(hb_old_speech[i], OLA_WIN_SHB_SWITCH_FOLD_FX[j]);
            hb_old_speech[i] = mac_r(
                l_tmp,
                hb_speech[j],
                OLA_WIN_SHB_SWITCH_FOLD_FX[L_SUBFR16K as usize - 4 - j],
            );
            i -= 1;
            j += 4;
        }
    }

    let lsp_spacing = wb_tbe_enc_lpc(st, &hb_old_speech, &mut lpc_wb);

    let uv_flag =
        i16::from(st.extl_brate == i32::from(WB_TBE_1K05) && sub(st.coder_type_raw, UNVOICED) == 0);

    vf_modified.copy_from_slice(&voice_factors[..NB_SUBFR16K as usize]);
    if sub(coder_type, VOICED) == 0 {
        for i in 1..NB_SUBFR as usize {
            vf_modified[i] = add(
                mult_r(26214, voice_factors[i]),
                mult_r(6553, voice_factors[i - 1]),
            );
        }
        if sub(st.l_frame, L_FRAME) != 0 {
            vf_modified[4] = add(
                mult_r(26214, voice_factors[4]),
                mult_r(6553, voice_factors[3]),
            );
        }
    }

    // from the low band excitation, generate the high band excitation
    let mut l_max_exc: i32 = 0;
    for &value in &bwe_exc_extended[..640] {
        l_max_exc = l_max_exc.max(l_abs(value));
    }
    let mut q_bwe_exc: i16 = 31;
    if l_max_exc != 0 {
        q_bwe_exc = norm_l(l_max_exc);
    }
    q_bwe_exc = sub(q_bwe_exc, 3);
    q_bwe_exc = add(q_bwe_exc, add(q_new, q_new));
    let mut n_mem: i16 = 0;
    find_max_mem_wb_enc(st, &mut n_mem);
    if sub(sub(q_bwe_exc, st.prev_q_bwe_exc), n_mem) > 0 {
        q_bwe_exc = add(st.prev_q_bwe_exc, n_mem);
    }
    if uv_flag != 0 && sub(q_bwe_exc, 20) > 0 {
        // restricted for the Q factor requirement of the random number generator (one bit of
        // headroom)
        q_bwe_exc = 20;
    }

    let mut prev_pow: i32 = 0;
    for i in 0..LOOKAHEAD {
        prev_pow = l_mac0(prev_pow, st.state_syn_shbexc[i], st.state_syn_shbexc[i]);
        // Q(2 * prev_Q_bwe_exc)
    }
    let rescale = sub(q_bwe_exc, st.prev_q_bwe_exc);
    rescale_gen_wb_mem_enc(st, rescale);
    bwe_exc_extended_16[..NL_BUFF_OFFSET as usize].copy_from_slice(&st.old_bwe_exc_extended);
    let sc = sub(q_bwe_exc, add(q_new, q_new));
    for i in 0..640 {
        bwe_exc_extended_16[i + NL_BUFF_OFFSET as usize] =
            round_word(l_shl(bwe_exc_extended[i], sc));
    }
    st.old_bwe_exc_extended
        .copy_from_slice(&bwe_exc_extended_16[640..640 + NL_BUFF_OFFSET as usize]);

    shaped_wb_excitation[..LOOKAHEAD].copy_from_slice(&st.state_syn_shbexc[..LOOKAHEAD]);
    let mut q_bwe_exc_ext = sub(q_bwe_exc, 16);
    gen_shaped_wb_excitation(
        &mut shaped_wb_excitation[LOOKAHEAD..],
        &lpc_wb,
        &mut exc4k_whtnd,
        &mut st.mem_csfilt,
        &mut st.mem_gen_sh_bexc_filt_down_shb,
        &mut st.mem_gen_sh_bexc_filt_down_wb2,
        &mut st.mem_gen_sh_bexc_filt_down_wb3,
        &mut st.state_lpc_syn,
        coder_type,
        &bwe_exc_extended_16,
        q_bwe_exc_ext,
        &mut st.bwe_seed,
        &vf_modified,
        uv_flag,
        st.igf,
    );

    let mut curr_pow: i32 = 0;
    for i in 0..LOOKAHEAD {
        let sample = shaped_wb_excitation[i + LOOKAHEAD];
        curr_pow = l_mac0(curr_pow, sample, sample); // Q(2 * Q_bwe_exc_ext)
    }
    if sub(voice_factors[0], 24576) > 0 {
        curr_pow = l_shr(curr_pow, 2);
    }
    let mut exp: i16 = 0;
    let mut l_scale = root_a_over_b(
        curr_pow,
        shl_r(q_bwe_exc_ext, 1),
        prev_pow,
        shl_r(sub(st.prev_q_bwe_exc, 16), 1),
        &mut exp,
    );
    for i in 0..LOOKAHEAD - 1 {
        let l_tmp = mult_32_16(l_scale, shaped_wb_excitation[i]); // Q(16 - exp + Q_bwe_exc_ext)
        shaped_wb_excitation[i] = round_word(l_shl(l_tmp, exp));
    }
    l_scale = root_a(l_scale, 31 - exp, &mut exp);
    let l_tmp = mult_32_16(l_scale, shaped_wb_excitation[LOOKAHEAD - 1]);
    shaped_wb_excitation[LOOKAHEAD - 1] = round_word(l_shl(l_tmp, exp));

    // update the WB excitation
    st.state_syn_shbexc[..LOOKAHEAD]
        .copy_from_slice(&shaped_wb_excitation[HB_FRAME..HB_FRAME + LOOKAHEAD]);

    estimate_shb_gain_shape(
        SHB_OVERLAP_LEN / 2,
        &hb_old_speech[FRAME_AT..],
        q_ns,
        &shaped_wb_excitation,
        q_bwe_exc_ext,
        &mut gain_shape,
        &SUBWIN_WB_FX,
        None,
    );

    wb_tbe_enc_smooth_gain_shape(st, &mut gain_shape);
    let p2m_in = pow_off_pk(&gain_shape, shr(NUM_SHB_SUBFR, 2), 1);

    if st.extl_brate == i32::from(WB_TBE_0K35) {
        for value in &mut gain_shape[..8] {
            *value = RECIP_ROOT_EIGHT_FX;
        }
    } else {
        push_indice(st, IND_UV_FLAG, uv_flag as u16, 1);
        // quantisation of the sub-frame gain parameter
        let extl = st.extl;
        quantize_shb_subgains(st, &mut gain_shape, extl);
    }

    // the power of the gains away from the peak gain after quantisation
    let p2m_out = pow_off_pk(&gain_shape, NUM_SHB_SUBFR / 2, 2);

    // estimate the gain parameter
    let mut gain_frame: i32 = 0;
    estimate_shb_frame_gain(
        SHB_OVERLAP_LEN / 2,
        &hb_old_speech[FRAME_AT..],
        q_ns,
        &shaped_wb_excitation,
        q_bwe_exc_ext,
        &gain_shape,
        &mut gain_frame,
        &WINDOW_WB_FX,
        &SUBWIN_WB_FX,
        0,
    );

    // a big difference in the power of the gains away from the peak gain due to poor quantisation
    // suppresses the energy of the high band
    if l_sub(p2m_out, l_shl(p2m_in, 1)) > 0 {
        let mut exp_out: i16 = 0;
        let l_tmp = root_a_over_b(l_shl(p2m_in, 1), 29, p2m_out, 29, &mut exp_out);
        gain_frame = l_shl(mult_32_32(gain_frame, l_tmp), exp_out); // Q18
    }

    let mut pit_buf_avg: i16 = 0;
    for i in 0..NB_SUBFR as usize {
        pit_buf_avg = add(pit_buf_avg, mult_r(pitch_buf[i], 82)); // Q6
    }
    let mut voicing_buf_avg: i16 = 0;
    for i in 0..3 {
        voicing_buf_avg = add(voicing_buf_avg, mult_r(voicing[i], 10912)); // Q15
    }
    // GainFrame *= max(min(pitBufAvg / voicingBufAvg, 1.0), 0.7)
    let mut tmp: i16 = 32767;
    if voicing_buf_avg > 0 {
        let exp = norm_s(voicing_buf_avg);
        tmp = div_s(crate::itu::basic_ops::shl(1, sub(14, exp)), voicing_buf_avg); // (14 - exp)
        let mut l_tmp = l_mult(pit_buf_avg, tmp); // (21 - exp)
        l_tmp = l_shl(l_tmp, add(exp, 10));
        tmp = round_word(l_tmp); // Q15
    }
    // s_min(tmp, 1.0) of a Word16 is the identity
    tmp = tmp.max(22938); // Q15
    gain_frame = mult_32_16(gain_frame, tmp); // Q18
    if sub(lsp_spacing, 328) < 0 && lsp_spacing != 0 {
        gain_frame = mult_32_16(gain_frame, 21299); // Q18
    }

    // 0.25 * sum(voice_factors)
    let mut l_tmp = l_mult(voice_factors[0], 8192);
    for i in 1..NB_SUBFR as usize {
        l_tmp = l_mac(l_tmp, voice_factors[i], 8192);
    }
    let avg_voice_fac = round_word(l_tmp);
    if st.igf != 0 && sub(coder_type, VOICED) == 0 {
        gain_frame = mult_32_16(gain_frame, 16384); // * 0.5
    } else if st.igf != 0 && sub(avg_voice_fac, 11469) > 0 {
        // 0.35 in Q15
        gain_frame = mult_32_16(gain_frame, 24576); // * 0.75
    }

    // quantisation of the frame gain parameter
    let mut rf_gain_frame_ind = st.rf_bwe_gain_fr_ind;
    let (extl, extl_brate) = (st.extl, st.extl_brate);
    quantize_shb_framegain(
        st,
        &mut gain_frame,
        extl,
        extl_brate,
        &mut rf_gain_frame_ind,
    );
    st.rf_bwe_gain_fr_ind = rf_gain_frame_ind;

    // adjust the sub-frame and frame gain of the synthesised SHB signal: scale the shaped
    // excitation
    scale_shaped_shb(
        SHB_OVERLAP_LEN / 2,
        &mut shaped_wb_excitation,
        &mut st.syn_overlap,
        &gain_shape,
        gain_frame,
        &WINDOW_WB_FX,
        &SUBWIN_WB_FX,
        &mut q_bwe_exc_ext,
        &mut dummy,
        0,
        0,
    );
    st.prev_q_bwe_exc = q_bwe_exc;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        st.codec_mode = 1;
        st.l_frame = 256;
        st.extl = WB_TBE;
        st.extl_brate = 1050;
        st.total_brate = 13200;
        crate::evs::enc::swb_tbe_enc::init_swb_enc_buffer(&mut st);
        crate::evs::enc::swb_tbe_enc::reset_shb_buffer_enc(&mut st);
        st
    }

    fn target(seed: i32) -> Vec<i16> {
        (0..80)
            .map(|i| ((((i * 7919 + seed * 104_729) % 4001) - 2000) / 2) as i16)
            .collect()
    }

    #[test]
    fn a_frame_pushes_the_lsf_gain_shape_and_frame_gain_indices_and_advances_the_memory() {
        let mut st = fresh();
        let excitation: Vec<i32> = (0..640).map(|i| ((i * 331) % 20001 - 10000) * 64).collect();
        wb_tbe_enc(
            &mut st,
            1,
            &target(3),
            &excitation,
            0,
            &[16384; 5],
            &[64 * 80; 4],
            &[20000; 3],
        );
        assert_eq!(st.ind_list[IND_SHB_LSF as usize].nb_bits, 8);
        assert_eq!(st.ind_list[IND_UV_FLAG as usize].nb_bits, 1);
        assert_eq!(st.prev_q_bwe_exc, st.prev_q_bwe_exc.min(31));
        assert!(st.prev_wb_gain_shape > 0);
        assert!(st.old_speech_wb.iter().any(|&sample| sample != 0));
    }

    #[test]
    fn the_lowest_extension_rate_keeps_the_lsf_index_in_the_state_for_mode2_and_fixes_the_gains() {
        let mut st = fresh();
        st.extl_brate = 350;
        st.codec_mode = 2;
        let excitation: Vec<i32> = (0..640).map(|i| ((i * 211) % 10001 - 5000) * 128).collect();
        wb_tbe_enc(
            &mut st,
            1,
            &target(5),
            &excitation,
            0,
            &[16384; 5],
            &[64 * 80; 4],
            &[20000; 3],
        );
        assert!(st.lsf_wb >= 0 && st.lsf_wb < 4);
        assert!(st.g_frame_wb >= 0 && st.g_frame_wb < 16);
        assert_eq!(st.ind_list[IND_SHB_LSF as usize].nb_bits, -1);
    }
}
