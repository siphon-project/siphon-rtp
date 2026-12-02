//! The encoder side of the guided packet loss concealment (TS 26.442 `lib_enc/guided_plc_enc.c`;
//! TS 26.447 §5.4): the simulation of the decoder's concealment on the encoder, from which the
//! side information of the next frame is derived.
//!
//! `Overflow` and `Carry`: nothing here reads them.

use crate::evs::basop::{mpy_32_16_1, mpy_32_16_r};
use crate::evs::cnst::{
    GENERIC, INT_FS_16K_FX, INT_FS_FX, L_EXC_MEM, L_FRAME16K, L_SUBFR, M, NB_SUBFR16K,
};
use crate::evs::com::basop_util::isqrt32;
use crate::evs::com::bitstream::push_next_indice;
use crate::evs::com::guided_plc_util::{
    get_concealed_lp, get_concealed_lsf, get_look_ahead_res_sig, modify_lsf,
    update_lsf_for_concealment,
};
use crate::evs::com::lsf_dec_bfi::plc_get_lsf_base;
use crate::evs::com::lsf_tools::lsf2lsp;
use crate::evs::com::tools::scale_sig;
use crate::evs::enc::state::{EncoderState, PlcEncEvs};
use crate::itu::basic_ops::{
    abs_s, add, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_sub, negate, norm_s, round_word, shl,
    shr, sub,
};
use crate::itu::stl2009::mac_r;

/// `coderLookAheadInnovation`: the pitch `pt[0]` of the look-ahead part of the frame, found by
/// the normalised correlation of the residual (of `speech_look_ahead_qx`, read from `look_at`
/// and back, with the Q12 LPC `a_3q12`) with its delayed self around the last pitch
/// `st.t0_4th`; `old_exc` is the excitation memory (`L_EXC_MEM + 8` samples).
pub fn coder_look_ahead_innovation(
    a_3q12: &[i16],
    pt: &mut i16,
    st: &mut PlcEncEvs,
    speech_look_ahead_qx: &[i16],
    look_at: usize,
    old_exc: &[i16],
    l_frame: i16,
) {
    let mut exc_buf_qx = [0i16; L_EXC_MEM as usize + 2 * L_SUBFR as usize + 8];
    let search_range: i16 = 9;

    let mut subfr_len = shl(L_SUBFR, 1); // 2*L_SUBFR
    if sub(L_FRAME16K, l_frame) > 0 {
        subfr_len = add(L_SUBFR, 48); // 1.75*L_SUBFR
    }

    // BASOP specific initialization.
    let base = L_EXC_MEM as usize + 8; // `exc_Qx = exc_buf_Qx + L_EXC_MEM + 8`
    exc_buf_qx[..base].copy_from_slice(&old_exc[..base]);

    // Get residual signal and target at lookahead part.
    // find LP residual signal for look-ahead part
    get_look_ahead_res_sig(
        speech_look_ahead_qx,
        look_at,
        a_3q12,
        &mut exc_buf_qx[base..],
        l_frame,
        2,
    );
    scale_sig(&mut exc_buf_qx[base..], subfr_len, 1);
    let ex = |i: i16| (base as isize + isize::from(i)) as usize;

    // find target signals
    let prev_pitch = st.t0_4th;
    // find best candidate of pitch lag
    let mut t0_fx = st.t0_4th;
    let mut max_ps: i32 = -0x7fff_ffff;
    let mut max_ps_e: i16 = 16;

    // find maximum
    let mut exc_max: i16 = 0;
    let mut tmp_loop = (-prev_pitch + search_range + subfr_len).min(0);
    let mut i = -prev_pitch - search_range;
    while i < tmp_loop {
        exc_max = exc_buf_qx[ex(i)].max(exc_max);
        i += 1;
    }
    for i in 0..subfr_len {
        exc_max = exc_max.max(exc_buf_qx[ex(i)]);
    }
    // calculate scaling factor for optimal precision and assure no overflow in dotproduct
    let mut exc_sh = sub(15, norm_s(sub(subfr_len, 1))); // ceil(ld(subfr_len))
    exc_sh = sub(exc_sh, norm_s(abs_s(exc_max).max(1))).max(0);
    exc_sh = shr(add(exc_sh, 1), 1);

    // scale buffer only where its needed
    tmp_loop = (-prev_pitch + search_range + subfr_len).min(0);
    let mut i = -prev_pitch - search_range;
    while i < tmp_loop {
        exc_buf_qx[ex(i)] = shr(exc_buf_qx[ex(i)], exc_sh);
        i += 1;
    }
    for i in 0..subfr_len {
        exc_buf_qx[ex(i)] = shr(exc_buf_qx[ex(i)], exc_sh);
    }

    // Calculate "big" dotproduct from buffer, including search range
    let mut alp_ini = l_deposit_l(0);
    let mut i = -prev_pitch - search_range;
    while i < -prev_pitch + search_range + subfr_len {
        alp_ini = l_mac(alp_ini, exc_buf_qx[ex(i)], exc_buf_qx[ex(i)]);
        i += 1;
    }

    let mut i = -search_range;
    while i < search_range {
        if sub(add(prev_pitch, i), st.pit_max) > 0 || sub(add(prev_pitch, i), st.pit_min) < 0 {
            i += 1;
            continue;
        }
        let mut ps = l_deposit_l(0);
        let mut alp_s1 = l_deposit_l(0);
        let mut alp_s2 = l_deposit_l(0);

        for k in 0..subfr_len {
            ps = l_mac(ps, exc_buf_qx[ex(k)], exc_buf_qx[ex(k - prev_pitch - i)]);
        }

        // calculate "small" dotproducts in order to subtract them from the "bigger" one
        let mut k = negate(add(prev_pitch, search_range));
        while k < -prev_pitch - i {
            alp_s1 = l_mac(alp_s1, exc_buf_qx[ex(k)], exc_buf_qx[ex(k)]);
            k += 1;
        }
        tmp_loop = sub(add(search_range, subfr_len), prev_pitch);
        let mut k = subfr_len - i - prev_pitch;
        while k < tmp_loop {
            alp_s2 = l_mac(alp_s2, exc_buf_qx[ex(k)], exc_buf_qx[ex(k)]);
            k += 1;
        }
        let mut alp = l_sub(alp_ini, l_add(alp_s1, alp_s2));
        alp = alp.max(1); // alp must not be 0
        let mut alp_e = shl(exc_sh, 1);
        let ps_e0 = shl(exc_sh, 1);
        alp = isqrt32(alp, &mut alp_e);
        ps = mpy_32_16_1(ps, round_word(alp)); // alp_e+ps_e

        let ps_e = add(alp_e, ps_e0);

        let max_ps_tmp = l_shl(max_ps, sub(max_ps_e, ps_e));

        if l_sub(max_ps_tmp, ps) < 0 {
            max_ps = l_add(ps, 0);
            max_ps_e = ps_e;
            t0_fx = add(prev_pitch, i);
        }
        i += 1;
    }
    let mantissa_max = max_ps;
    if mantissa_max < 0 {
        t0_fx = st.t0_4th;
    }

    // Update excitation
    *pt = t0_fx;
}

/// `enc_prm_side_Info`: write the guided PLC's side information of the frame: one flag bit, and
/// with it the 4-bit pitch change of the look-ahead part.
pub fn enc_prm_side_info(st: &mut EncoderState) {
    let bits_per_subfr: i16 = 4;
    let search_range: i16 = 8;

    if sub(st.plc_ext.n_bits, 1) > 0 {
        push_next_indice(st, 1, 1);

        let mut diff_pitch = sub(st.plc_ext.t0, st.plc_ext.t0_4th);
        if sub(diff_pitch, sub(search_range, 1)) > 0 || sub(diff_pitch, add(-search_range, 1)) < 0 {
            diff_pitch = -8;
        }

        push_next_indice(st, add(diff_pitch, search_range) as u16, bits_per_subfr);
    } else {
        push_next_indice(st, 0, 1);
    }
}

/// `encoderSideLossSimulation`: update the encoder's copy of the decoder's concealment state
/// (`st.plc_ext`) with the quantized LSFs `lsf_q` and the stability factor, then simulate the
/// concealment of the frame: the LSFs only with `calc_only_isf` (the pitch is then the last
/// one), else also the look-ahead pitch `plc_ext.t0` from the concealed LPC.
pub fn encoder_side_loss_simulation(
    st: &mut EncoderState,
    lsf_q: &[i16],
    stab_fac: i16,
    calc_only_isf: i8,
    l_frame: i16,
) {
    let mu = M as usize;
    let mut lsp_local_q15 = [0i16; M as usize];

    // Decoder State Update
    if sub(l_frame, L_FRAME16K) == 0 {
        lsf2lsp(lsf_q, &mut lsp_local_q15, M, i32::from(INT_FS_16K_FX));
    } else {
        lsf2lsp(lsf_q, &mut lsp_local_q15, M, i32::from(INT_FS_FX));
    }

    // base for differential XSF coding
    let xsf_base = plc_get_lsf_base(st.lpc_quantization, i16::from(st.narrow_band), st.sr_core);

    st.plc_ext.mem_ma_14_q1.copy_from_slice(&st.mem_ma[..mu]);
    st.plc_ext.mem_ar.copy_from_slice(&st.mem_ar[..mu]);

    // ISF parameter processing for concealment
    update_lsf_for_concealment(&mut st.plc_ext, lsf_q, M);
    st.plc_ext.stab_fac_q15 = stab_fac;

    st.plc_ext.lsfold_14_q1.copy_from_slice(&lsf_q[..mu]);
    st.plc_ext.lspold_q15.copy_from_slice(&lsp_local_q15);

    if calc_only_isf != 0 {
        // ISF concealment simulation
        get_concealed_lsf(&mut st.plc_ext, xsf_base, st.clas, l_frame);
        st.plc_ext.t0 = st.plc_ext.t0_4th;
    } else {
        let exc_mem = L_EXC_MEM as usize;
        let mut old_exc_qx = [0i16; L_EXC_MEM as usize + 8];
        let mut a_3q12 = [0i16; (NB_SUBFR16K as usize + 1) * (M as usize + 1)];

        // calculate Q-value for input speech
        let look_at = st.speech_enc_pe + l_frame as usize;

        old_exc_qx[..8].copy_from_slice(&st.plc_ext.old_exc_qold);
        old_exc_qx[8..8 + exc_mem].copy_from_slice(&st.lp_dmem.old_exc[..exc_mem]);
        scale_sig(&mut old_exc_qx, 8, st.plc_ext.q_exp);

        // ISF concealment simulation
        get_concealed_lp(&mut st.plc_ext, &mut a_3q12, xsf_base, st.clas, l_frame);

        // apply encoder side PLC simulation
        st.plc_ext.pit_min = st.pit_min;
        st.plc_ext.pit_max = st.pit_max;
        let mut t0 = 0;
        coder_look_ahead_innovation(
            &a_3q12,
            &mut t0,
            &mut st.plc_ext,
            &st.buf_speech_enc_pe,
            look_at,
            &old_exc_qx,
            l_frame,
        );
        st.plc_ext.t0 = t0;
    }
}

/// `GplcTcxEncSetup`: set up the guided PLC state for a TCX frame: the pitch, and the change of
/// the Q-format of the excitation memory since the last frame.
pub fn gplc_tcx_enc_setup(st: &mut EncoderState, q_new: i16) {
    st.plc_ext.t0_4th = st.tcxltp_pitch_int;
    st.plc_ext.q_exp = sub(q_new, st.plc_ext.q_new);
    st.plc_ext.q_new = q_new;
    st.plc_ext.old_exc_qold.fill(0);
}

/// `encSideSpecPowDiffuseDetector`: whether the spectral power of the concealed frame should be
/// diffused (1), from how much the concealed LSFs `lsf_con` improve on the modified ones
/// against the reference `lsf_ref`; `prev_lsf4_mean` is the mean of the lowest four LSFs of the
/// last frame and is updated.
pub fn enc_side_spec_pow_diffuse_detector(
    lsf_ref: &[i16],
    lsf_con: &[i16],
    sr_core: i32,
    prev_lsf4_mean: &mut i16,
    sw: i8,
    coder_type: i16,
) -> i16 {
    // calculate the mean of the lowest 4 LSFs
    let mut l_tmp = l_mult(lsf_ref[0], 8192 /* 1.0/4.0 Q15 */);
    l_tmp = l_mac(l_tmp, lsf_ref[1], 8192);
    l_tmp = l_mac(l_tmp, lsf_ref[2], 8192);
    let lsf4_mean = mac_r(l_tmp, lsf_ref[3], 8192);

    let mut idx: i16 = 0;
    if sw != 0 {
        let mut lsf_mod = [0i16; M as usize];
        lsf_mod.copy_from_slice(&lsf_con[..M as usize]);

        modify_lsf(&mut lsf_mod, M, sr_core, 1);

        let mut cum_dist1: i32 = 0;
        let mut cum_dist2: i32 = 0;

        let mut cnt_imprv: i16 = 0;

        let (th, th_dif): (i16, i16) = if sr_core == 16000 {
            (2560, 288) // LSF
        } else {
            (2048, 230) // LSF
        };

        for i in 0..M as usize {
            let tmp = sub(lsf_con[i], lsf_ref[i]);
            let dist1 = l_mult(tmp, tmp);
            let tmp = sub(lsf_mod[i], lsf_ref[i]);
            let dist2 = l_mult(tmp, tmp);

            if l_sub(dist1, dist2) > 0 {
                cnt_imprv = add(cnt_imprv, 1);
            }
            cum_dist1 = l_add(cum_dist1, dist1);
            cum_dist2 = l_add(cum_dist2, dist2);
        }

        if l_sub(cum_dist1, l_add(cum_dist2, mpy_32_16_1(cum_dist2, 4915))) > 0
            && sub(sub(lsf4_mean, *prev_lsf4_mean), th_dif) > 0
            && sub(*prev_lsf4_mean, th) < 0
            && sub(cnt_imprv, 2) > 0
            && sub(coder_type, GENERIC) == 0
        {
            idx = 1;
        }
    }
    // update parameters
    *prev_lsf4_mean = lsf4_mean;

    idx
}

/// `updateSpecPowDiffuseIdx`: update the running mean of the codebook gains and clear the
/// diffuse index when the gain did not rise and the pitch gain is high.
pub fn update_spec_pow_diffuse_idx(st: &mut EncoderState) {
    st.mean_gc[1] = st.gain_code[0];
    let mut min_gp = st.bpf_gain_t[0];

    for k in 1..4 {
        st.mean_gc[1] = l_add(st.mean_gc[1], st.gain_code[k]);
        min_gp = min_gp.min(st.bpf_gain_t[k]);
    }

    // Suppress saturation warning in threshold comparison.
    if l_sub(
        st.mean_gc[1],
        l_add(
            st.mean_gc[0],
            mpy_32_16_r(st.mean_gc[0], 3211 /* 0.098 Q15 */),
        ),
    ) < 0
        || sub(min_gp, 13435 /* 0.82 Q14 */) > 0
    {
        st.glr_idx[0] = 0;
    }
    st.mean_gc[0] = st.mean_gc[1];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_keeps_the_pitch_and_the_change_of_q_format() {
        let mut st = Box::new(EncoderState::zeroed());
        st.tcxltp_pitch_int = 77;
        st.plc_ext.q_new = 3;
        st.plc_ext.old_exc_qold = [5; 8];
        gplc_tcx_enc_setup(&mut st, 7);
        assert_eq!(
            (st.plc_ext.t0_4th, st.plc_ext.q_exp, st.plc_ext.q_new),
            (77, 4, 7)
        );
        assert_eq!(st.plc_ext.old_exc_qold, [0; 8]);
    }

    #[test]
    fn the_side_information_is_one_flag_bit_or_the_flag_and_the_pitch_change() {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        st.plc_ext.n_bits = 1;
        enc_prm_side_info(&mut st);
        assert_eq!((st.ind_list[0].value, st.ind_list[0].nb_bits), (0, 1));
        st.plc_ext.n_bits = 5;
        st.plc_ext.t0 = 100;
        st.plc_ext.t0_4th = 97;
        enc_prm_side_info(&mut st);
        assert_eq!((st.ind_list[1].value, st.ind_list[1].nb_bits), (1, 1));
        assert_eq!((st.ind_list[2].value, st.ind_list[2].nb_bits), (3 + 8, 4));
    }

    #[test]
    fn a_pitch_change_out_of_range_is_coded_as_the_lowest_step() {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        st.plc_ext.n_bits = 5;
        st.plc_ext.t0 = 140;
        st.plc_ext.t0_4th = 100;
        enc_prm_side_info(&mut st);
        assert_eq!(st.ind_list[1].value, 0);
    }
}
