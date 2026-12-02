//! `pre_proc_fx`, second part: LP analysis at 12.8 kHz, weighted speech, open-loop pitch, the
//! noise estimation that follows it and the spectral tilt / UC and VC frame selection.

use super::{PreProcFrame, Work, INP_MEM};
use crate::evs::cnst::{
    ACELP_24K40, GAMMA1, INT_FS_FX, L_FRAME, L_SUBFR, L_WSP_MEM, M, NB_SUBFR, PIT_MIN_EXTEND,
    TILT_FAC_FX,
};
use crate::evs::com::lsf_tools::{lsf_stab, lsp2lsf};
use crate::evs::enc::analy_lp::analy_lp;
use crate::evs::enc::find_tilt::find_tilt;
use crate::evs::enc::find_uv::find_uv;
use crate::evs::enc::find_wsp::find_wsp;
use crate::evs::enc::nois_est::noise_est;
use crate::evs::enc::pitch_ol::{pitch_ol, pitch_ol_init};
use crate::evs::enc::pitch_ol2::{pitch_ol2, stable_high_pitch_detect};
use crate::evs::enc::scale_enc::scale_wsp;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::vad_param_updt::vad_param_updt;
use crate::itu::basic_ops::{add, l_sub};
use crate::CodecError;

/// `L_WSP_MEM` as an index.
const WSP_MEM: usize = L_WSP_MEM as usize;

/// From the LP analysis to the coder type of the UC / VC frame selection.
pub(super) fn lp_and_pitch(
    st: &mut EncoderState,
    frame: &mut PreProcFrame,
    w: &mut Work,
) -> Result<(), CodecError> {
    let speech_at = INP_MEM - w.l_look as usize;

    // LP analysis
    let alw_pitch_lag_12k8 = [st.old_pitch_la; 2];
    let alw_voicing = [st.old_voicing_la; 2];

    analy_lp(
        &frame.old_inp_12k8,
        speech_at,
        L_FRAME,
        w.l_look,
        &mut frame.ener,
        &mut frame.a,
        &mut frame.eps_p_h,
        &mut frame.eps_p_l,
        &mut frame.lsp_new,
        &mut frame.lsp_mid,
        &mut st.lsp_old1,
        &alw_pitch_lag_12k8,
        &alw_voicing,
        12800,
        frame.q_new,
        &mut frame.q_r,
    );

    lsp2lsf(&frame.lsp_new, &mut w.lsf_new, M, i32::from(INT_FS_FX));
    w.stab_fac = lsf_stab(&w.lsf_new, &st.lsf_old1, 0, L_FRAME);
    st.lsf_old1 = w.lsf_new;

    // Compute weighted input (for OL pitch analysis)
    find_wsp(
        &frame.a,
        &frame.old_inp_12k8,
        speech_at,
        &mut w.old_wsp[WSP_MEM..],
        &mut st.mem_wsp,
        TILT_FAC_FX,
        L_FRAME,
        w.l_look,
        L_SUBFR,
        &mut frame.aw,
        GAMMA1,
        NB_SUBFR,
    );

    w.q_wsp_exp = w.q_exp;
    // The reference scales `old_wsp[0..L_WSP_MEM]` in place and then copies it onto itself
    // (`Scale_wsp` is given `wsp` and `old_wsp`, the same buffer); here the copy is explicit.
    let mut old_wsp12k8 = [0i16; WSP_MEM];
    old_wsp12k8.copy_from_slice(&w.old_wsp[..WSP_MEM]);
    scale_wsp(
        &mut w.old_wsp,
        WSP_MEM,
        &mut st.old_wsp_max,
        &mut frame.shift,
        &mut w.q_wsp_exp,
        &mut st.old_wsp_shift,
        &mut st.old_wsp2,
        &mut st.mem_decim2,
        &mut old_wsp12k8,
        add(L_FRAME, w.l_look),
    );
    w.shift_exp = crate::itu::basic_ops::sub(w.q_wsp_exp, w.q_exp);

    if frame.vad_flag == 0 {
        // reset the OL pitch tracker memories during inactive frames
        pitch_ol_init(
            &mut st.old_thres,
            &mut st.old_pitch,
            &mut st.delta_pit,
            &mut st.old_corr,
        );
    }

    pitch_ol(
        &mut frame.pitch,
        &mut frame.voicing,
        &mut st.old_pitch,
        &mut st.old_corr,
        w.corr_shift,
        &mut st.old_thres,
        &mut st.delta_pit,
        &mut st.old_wsp2,
        &w.old_wsp[WSP_MEM..],
        &mut st.mem_decim2,
        w.rel_e,
        st.clas,
        st.bwidth,
        st.opt_sc_vbr,
    );

    // Updates for adaptive lag window memory
    st.old_pitch_la = frame.pitch[2];
    st.old_voicing_la = frame.voicing[2];

    // Detection of very short stable pitch period (MODE1 bit-rates)
    stable_high_pitch_detect(
        &mut w.flag_spitch,
        &mut frame.pitch,
        &frame.voicing,
        &w.old_wsp,
        WSP_MEM,
        frame.local_vad,
        &mut st.voicing_sm,
        &mut st.voicing0_sm,
        &mut st.lf_energy_ratio_sm,
        &mut st.predecision_flag,
        &mut st.diff_sm,
        &mut st.energy_sm,
        frame.q_new,
        &st.lg_bin_e,
    );

    fractional_pitch(st, frame, w);

    let old_pitch1 = st.pit_o;

    // Update estimated noise energy and voicing cut-off frequency
    noise_est(
        st,
        &w.tmp_n,
        &frame.pitch,
        &frame.voicing,
        &frame.eps_p_h,
        &frame.eps_p_l,
        frame.etot,
        w.rel_e,
        w.corr_shift,
        &w.tmp_e,
        &frame.fr_bands,
        &mut w.cor_map_sum,
        &mut w.sp_div,
        &mut w.q_sp_div,
        &mut w.non_sta_x,
        &mut w.loc_harm,
        &w.lf_e,
        frame.q_new,
        w.le_min_scaled,
        &mut w.sp_floor,
    );

    // Update parameters used in the VAD and DTX
    vad_param_updt(
        st,
        &frame.pitch,
        &frame.voicing,
        old_pitch1,
        w.corr_shift,
        &frame.a,
    );

    // Find spectral tilt, UC and VC frame selection
    find_tilt(
        &frame.fr_bands,
        &st.bckr,
        &mut w.ee,
        &frame.pitch,
        &frame.voicing,
        &w.lf_e,
        w.corr_shift,
        st.input_bwidth,
        st.max_band,
        &mut w.hp_e,
        st.codec_mode,
        frame.q_new,
        &mut st.bckr_tilt_lt,
        st.opt_sc_vbr,
    );

    frame.coder_type = find_uv(
        st,
        &w.pitch_fr,
        &w.voicing_fr,
        &frame.voicing,
        &frame.old_inp_12k8,
        speech_at,
        frame.local_vad,
        &w.ee,
        w.corr_shift,
        w.rel_e,
        frame.etot,
        &w.hp_e,
        frame.q_new,
        &mut w.flag_spitch,
        st.voicing_sm,
        frame.shift,
        w.last_core_orig,
    );
    Ok(())
}

/// 1/4 pitch precision improvement (up to 24.4 kbit/s), else the open-loop pitch per subframe.
fn fractional_pitch(st: &EncoderState, frame: &PreProcFrame, w: &mut Work) {
    if l_sub(st.total_brate, i32::from(ACELP_24K40)) <= 0 {
        // 1/4 pitch precision improvement
        let positions = [
            (0, frame.pitch[0]),
            (L_SUBFR, frame.pitch[0]),
            (2 * L_SUBFR, frame.pitch[1]),
            (3 * L_SUBFR, frame.pitch[1]),
        ];
        for (subframe, (position, pitch)) in positions.into_iter().enumerate() {
            pitch_ol2(
                PIT_MIN_EXTEND,
                pitch,
                &mut w.pitch_fr[subframe],
                &mut w.voicing_fr[subframe],
                position,
                &w.old_wsp,
                WSP_MEM,
                7,
            );
        }
    } else {
        w.pitch_fr = [
            frame.pitch[0],
            frame.pitch[0],
            frame.pitch[1],
            frame.pitch[1],
        ];
        w.voicing_fr = [
            frame.voicing[0],
            frame.voicing[0],
            frame.voicing[1],
            frame.voicing[1],
        ];
    }
}
