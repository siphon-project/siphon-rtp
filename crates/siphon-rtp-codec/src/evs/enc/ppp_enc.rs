//! TS 26.442 `lib_enc/ppp_enc_fx.c`: the quarter-rate PPP quantiser of SC-VBR
//! ([`ppp_quarter_encoder`], TS 26.445 §5.2.3.4) and the decision whether a frame is coded by PPP
//! ([`set_ppp_mode`], the PPP - CELP - CELP pattern).

use crate::evs::cnst::{
    ACELP_7K20, GENERIC, HQ_CORE, INACTIVE, IND_AMP0, IND_AMP1, IND_GLOBAL_ALIGNMENT, IND_POWER,
    L_FRAME, NB, PPP_LAG_THRLD, PPP_NELP_2K80, TRANSITION, UNVOICED, VOICED,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::tools::{find_remd, rint_new};
use crate::evs::com::wi::{
    copy_phase, dtfs_adjust_lag, dtfs_alignment_fine_new, dtfs_car2pol, dtfs_copy, dtfs_new,
    dtfs_quant_cw, get_sin_cos_tab, q2phase_shift, DtfsStructure,
};
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    add, div_s, extract_l, l_add, l_mult, l_shl, l_shr, norm_s, shl, shr, sub,
};
use crate::itu::stl2009::lshr;

/// `PPP_LAG_THRLD_Q6` = `180*64`: the pitch lag above which PPP is not used, Q6.
const PPP_LAG_THRLD_Q6: i16 = 180 * 64;

/// `ppp_quarter_encoder_fx`: quantise the prototype `v_currcw_nq_fx` of the frame (the previous
/// prototype `prev_cw_e_fx` of lag `prev_cw_lag`, the LPC `curr_lpc_fx`, Q12) at quarter rate: its
/// amplitudes (two indices and the power index) and its alignment to the previous prototype, all
/// pushed as indices. `currcw_q_fx` is the quantised prototype, `targetcw_fx` the one with the
/// quantised amplitudes and the unquantised phase; the last band gains and the ERB vector are
/// updated. Returns 0 when the amplitude quantisation or the alignment is not good enough (the
/// frame has to be bumped up), 1 otherwise.
///
/// The reference passes `lastLgainE` / `lastHgainE` / `lasterbE` as pointers into the state it
/// also receives; here they are separate arguments, which the caller writes back.
#[allow(clippy::too_many_arguments)]
pub fn ppp_quarter_encoder(
    currcw_q_fx: &mut DtfsStructure,
    targetcw_fx: &mut DtfsStructure,
    prev_cw_lag: i16,
    v_currcw_nq_fx: DtfsStructure,
    curr_lpc_fx: &[i16],
    last_lgain_e_fx: &mut i16,
    last_hgain_e_fx: &mut i16,
    lasterb_e_fx: &mut [i16],
    prev_cw_e_fx: DtfsStructure,
    s_fx: &mut [i16],
    c_fx: &mut [i16],
    st: &mut EncoderState,
) -> i16 {
    let mut prevdtfs_fx = dtfs_new();
    let mut power_idx_fx: i16 = 0; // Codebook index for the power quantization for PPP
    let mut amp_idx_fx = [0_i16; 2]; // Codebook index for the Amplitude quantization for PPP

    dtfs_copy(currcw_q_fx, &v_currcw_nq_fx);
    dtfs_copy(&mut prevdtfs_fx, &prev_cw_e_fx);

    let l = currcw_q_fx.lag;
    let temp_l_fx = currcw_q_fx.lag;
    let temp_pl_fx = prev_cw_lag;

    dtfs_adjust_lag(&mut prevdtfs_fx, l);

    // z = ((L_FRAME-temp_l)*(temp_l+temp_pl))/(2*temp_l*temp_pl);
    // Erot = (float) (temp_l - rint_new(temp_l*(z - floor(z))));
    let temp = sub(L_FRAME, temp_l_fx); // Q0
    let mut exp = norm_s(temp_pl_fx);
    let mut tmp = div_s(shl(1, sub(14, exp)), temp_pl_fx); // Q(29-exp)
    let mut l_tmp = l_mult(temp, tmp); // Q(31-exp); +1 due to /2
    l_tmp = l_shl(l_tmp, sub(exp, 15)); // Q16

    exp = norm_s(temp_l_fx);
    tmp = div_s(shl(1, sub(14, exp)), temp_l_fx); // Q(29-exp)
    let mut l_tmp1 = l_mult(temp, tmp); // Q(31-exp); +1 due to /2
    l_tmp1 = l_shl(l_tmp1, sub(exp, 15)); // Q16

    l_tmp = l_add(l_tmp, l_tmp1); // Q16

    tmp = lshr(extract_l(l_tmp), 1); // Q15
    l_tmp = l_mult(temp_l_fx, tmp); // Q16
    let temp = rint_new(l_tmp);
    let erot_fx = sub(temp_l_fx, temp); // Q0

    get_sin_cos_tab(currcw_q_fx.lag, s_fx, c_fx); // get cos and sin tables for lag
    q2phase_shift(
        &mut prevdtfs_fx,
        shl(erot_fx, 2),
        currcw_q_fx.lag,
        s_fx,
        c_fx,
    );

    dtfs_copy(targetcw_fx, currcw_q_fx);
    // Amplitude Quantization
    dtfs_car2pol(currcw_q_fx); // at this point currCW_q=curr_nq

    // As the upper cut of freqencies are normalized to 12800, we have to multiply upper cut off
    // freq by 2.56(1/12800 in Q15)
    let ltempn = l_mult(currcw_q_fx.upper_cut_off_freq, 10486); // Q0+Q27 = Q28
    currcw_q_fx.upper_cut_off_freq = l_shr(ltempn, 13) as i16; // Q15
    let ltempn = l_mult(currcw_q_fx.upper_cut_off_freq_of_interest, 10486); // Q0+Q27 = Q28
    currcw_q_fx.upper_cut_off_freq_of_interest = l_shr(ltempn, 13) as i16; // Q15

    let mut return_flag = dtfs_quant_cw(
        currcw_q_fx,
        prev_cw_lag,
        curr_lpc_fx,
        &mut power_idx_fx,
        &mut amp_idx_fx,
        last_lgain_e_fx,
        last_hgain_e_fx,
        lasterb_e_fx,
        s_fx,
        c_fx,
    );

    // De-normalize cut off frequencies
    let mut ltempd: i32 = 0;
    let ltempn = l_shl(i32::from(currcw_q_fx.upper_cut_off_freq), 13); // Q28
    currcw_q_fx.upper_cut_off_freq = find_remd(ltempn, 20971, &mut ltempd) as i16;
    let ltempn = l_shl(i32::from(currcw_q_fx.upper_cut_off_freq_of_interest), 13); // Q28
    currcw_q_fx.upper_cut_off_freq_of_interest = find_remd(ltempn, 20971, &mut ltempd) as i16;

    push_indice(st, IND_AMP0, amp_idx_fx[0] as u16, 6);
    push_indice(st, IND_AMP1, amp_idx_fx[1] as u16, 6);
    push_indice(st, IND_POWER, power_idx_fx as u16, 6);

    // Phase copying is done through copy_phase instead of car2pol and pol2car
    // (the reference passes TARGETCW as both the phase source and the result: its `Q` is already
    // the result's when the harmonics are read)
    let mut phase_source = *targetcw_fx;
    phase_source.q = sub(currcw_q_fx.q, 1);
    copy_phase(&phase_source, *currcw_q_fx, targetcw_fx);
    // Phase copying is done through copy_phase instead of car2pol and pol2car
    let quantised = *currcw_q_fx;
    copy_phase(&prevdtfs_fx, quantised, currcw_q_fx);
    // Copying phase spectrum over
    // mvr2r(PREVDTFS->b, CURRCW_Q->b, (short)(CURRCW_Q->lag>>1)+1 );

    // DTFS_pol2car(CURRCW_Q);
    // DTFS_pol2car(TARGETCW);

    let mut tmp_fx = dtfs_alignment_fine_new(*targetcw_fx, currcw_q_fx, s_fx, c_fx);

    if sub(add(tmp_fx, 12), 28) > 0 || add(tmp_fx, 12) < 0 {
        tmp_fx = 0;
        return_flag = 0;
    }

    // DTFS_phaseShift( CURRCW_Q,(float)(PI2*tmp/CURRCW_Q->lag) );
    q2phase_shift(currcw_q_fx, tmp_fx, currcw_q_fx.lag, s_fx, c_fx);

    push_indice(st, IND_GLOBAL_ALIGNMENT, shr(add(tmp_fx, 12), 2) as u16, 3);

    return_flag
}

/// `set_ppp_mode_fx`: decide whether the frame is coded by PPP (`st.ppp_mode`, imposing the
/// PPP - CELP - CELP pattern; `st.pppcount_e` holds the number of consecutive voiced frames) and
/// adjust the coder type and the VAD flag for the SC-VBR modes: unvoiced for the hangover and
/// the first five frames, generic when PPP is dropped or an HQ frame would follow PPP or NELP
/// in NB.
#[allow(clippy::too_many_arguments)]
pub fn set_ppp_mode(
    st: &mut EncoderState,
    coder_type: &mut i16,
    noisy_speech_ho: i16,
    clean_speech_ho: i16,
    nb_speech_ho: i16,
    local_vad: i16,
    local_vad_he: i16,
    vad_flag: &mut i16,
    t_op: &[i16],
    sp_aud_decision1: i16,
) {
    if sub(*vad_flag, 1) == 0
        && (sub(noisy_speech_ho, 1) == 0
            || sub(clean_speech_ho, 1) == 0
            || sub(nb_speech_ho, 1) == 0)
        && (local_vad == 0 || local_vad_he == 0)
    {
        *coder_type = UNVOICED;
    }

    // avoid HO frame go to GSC
    if sub(*coder_type, INACTIVE) == 0 && *vad_flag == 0 && sub(st.last_nelp_mode, 1) == 0 {
        *coder_type = UNVOICED;
    }

    // force the coder to NELP mode during the first five frames
    // this will indicate the decoder that the coder is operating in the VBR mode
    if sub(st.ini_frame, 5) < 0 {
        *coder_type = UNVOICED;
        *vad_flag = 1;
    }
    // Pattern PPP-CELP-CELP (pppcountE holds number of consecutive PPP frames)
    if sub(*coder_type, VOICED) != 0 || sub(st.last_coder_type, TRANSITION) == 0 {
        // ensure no transient to PPP transition
        st.pppcount_e = 0;
    } else {
        // current mode is voiced
        st.pppcount_e = add(st.pppcount_e, 1);
        if (sub(st.pppcount_e, 1) == 0
            && sub(st.last_last_ppp_mode, 1) != 0
            && st.rate_control == 0)
            || (sub(st.pppcount_e, 1) == 0 && st.mode_qqf != 0)
        {
            st.ppp_mode = 1;
            st.core_brate = i32::from(PPP_NELP_2K80);
        } else if sub(st.pppcount_e, 2) == 0 {
            if st.last_ppp_mode != 0 && st.mode_qqf == 0 {
                // QFF mode
                st.ppp_mode = 0;
            } else {
                // QQF Mode
                st.ppp_mode = 1;
                st.core_brate = i32::from(PPP_NELP_2K80);
            }
        } else {
            st.ppp_mode = 0;
            st.pppcount_e = 0;
        }
    }

    if st.ppp_mode == 0 && sub(st.set_ppp_generic, 1) == 0 {
        st.set_ppp_generic = 0;
        *coder_type = GENERIC;
    }

    if st.last_core == HQ_CORE {
        st.ppp_mode = 0;
        st.set_ppp_generic = 0;
        *coder_type = TRANSITION;
    }

    // if it were about to go from ppp->HQ
    if st.last_ppp_mode != 0
        && st.ppp_mode == 0
        && sp_aud_decision1 != 0
        && sub(st.bwidth, NB) == 0
        && st.opt_sc_vbr != 0
    {
        st.avoid_hq_vbr_nb = 1;
        *coder_type = GENERIC;
    }

    // if it were about to go from nelp->HQ
    if st.last_nelp_mode != 0
        && sp_aud_decision1 != 0
        && sub(st.bwidth, NB) == 0
        && st.opt_sc_vbr != 0
    {
        st.avoid_hq_vbr_nb = 1;
        *coder_type = GENERIC;
    }

    if (sub(st.old_pitch_buf[2 * 4 - 1], PPP_LAG_THRLD_Q6) > 0
        || sub(t_op[1], PPP_LAG_THRLD) > 0
        || st.last_opt_sc_vbr == 0)
        && sub(st.ppp_mode, 1) == 0
    {
        st.ppp_mode = 0;
        st.core_brate = i32::from(ACELP_7K20);
    }
}
