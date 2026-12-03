//! TS 26.442 `lib_enc/enc_gen_voic_rf_fx.c`: the channel-aware (RF) partial copy encoder
//! ([`coder_acelp_rf`]: the excitation of the ACELP partial copy) and the reset of its indices
//! ([`reset_rf_indices`]).
//!
//! The partial copy runs on its own memories (`st.rf_*`): the excitation and the synthesis it
//! works in are the buffers `core_encode_openloop` saved before the primary encoding, and the
//! parameters it produces go to the `st.rf_indx_*` buffers at index 0 (the reference writes them
//! through a pointer that runs on into the next entries of the array, so those are used flat
//! here).
//!
//! `Overflow`: nothing here reads it. `Carry`: the pulse indexing reads it, through `st.stl`.

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    ACELP_CORE, ACELP_MODE_MAX, L_DIV_MAX, L_EXC_MEM, L_FRAME, L_SUBFR, M, MAX_RF_FEC_OFFSET,
    NB_SUBFR16K, NORMAL_OPERATION, RF_NO_DATA, UNVOICED_CLAS,
};
use crate::evs::com::bits_alloc::bits_alloc_config_acelp;
use crate::evs::com::enhancer::e_util_enhancer;
use crate::evs::com::est_tilt::e_util_voice_factor;
use crate::evs::com::residu::residu3;
use crate::evs::com::syn_filt::e_util_synthesis;
use crate::evs::com::tools::{scale_sig, set16};
use crate::evs::enc::enc_acelp::{
    e_acelp_adaptive_codebook, e_acelp_innovative_codebook, e_acelp_xy2_corr, AcelpCbkCorr,
};
use crate::evs::enc::find_tar::find_targets;
use crate::evs::enc::gain_enc::es_pred_enc;
use crate::evs::enc::gp_clip::{gp_clip_test_gain_pit, mode2_gp_clip};
use crate::evs::enc::nelp_enc::nelp_encoder;
use crate::evs::enc::pit_enc::{mode2_pit_encode, Mode2Pitch, Mode2PitchRange};
use crate::evs::enc::q_gain2p::encode_acelp_gains;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{add, l_add, l_mac, l_shl, round_word, shr, sub};

// Derived constants of lib_com/cnst_fx.h that the generator does not emit.
pub(crate) const RF_NOPRED: i16 = ACELP_MODE_MAX + 1;
pub(crate) const RF_GENPRED: i16 = ACELP_MODE_MAX + 2;
pub(crate) const RF_NELP: i16 = ACELP_MODE_MAX + 3;

const SUBFR: usize = L_SUBFR as usize;
const ORDER: usize = M as usize;
const EXC_MEMORY: usize = L_EXC_MEM as usize;

/// The inputs of one `coder_acelp_rf` frame that the subframe loop only reads, with the scalings
/// derived from `Q_new` and `shift`.
struct RfFrameInput<'a> {
    coder_type: i16,
    a: &'a [i16],
    aq: &'a [i16],
    voicing: &'a [i16],
    t_op: &'a [i16],
    stab_fac: i16,
    q_new: i16,
    shift: i16,
    xn_exp: i16,
    q_xn: i16,
    q_new_p5: i16,
    l_frame: i16,
    rf_frame_type: i16,
    es_pred_rf: i16,
}

/// The locals of `coder_acelp_rf` that live across its subframes.
struct RfLoop {
    pitch: Mode2Pitch,
    g_corr: AcelpCbkCorr,
    res_save: i16,
    /// `nSubfr`: the subframe the partial copy's parameters are written at.
    n_subfr: usize,
    /// `j_subfr`: the subframe of the configuration tables.
    j_subfr: usize,
    gain_pit: i16,
    prev_gain_pit: i16,
    gain_code: i32,
    voice_fac: i16,
    past_gcode: i32,
    gain_inov: i16,
    code: [i16; SUBFR],
    exc2: [i16; SUBFR],
    exc_nelp: [i16; L_FRAME as usize],
}

/// `coder_acelp_rf`: encode the excitation of the ACELP partial copy of a frame (`st.rf_*`
/// memories and `st.rf_indx_*` parameters, TS 26.445 §5.8): the partial copy's configuration for
/// its frame type, then per subframe the targets, the closed-loop pitch (all-pred and gen-pred
/// frames), the algebraic codebook (no-pred and gen-pred) and the gains of the first and third
/// subframe, with the excitation and the synthesis kept in `exc_buf` / `syn_buf`.
///
/// `a` / `aq` are the weighted and the quantised (`Aq_rf`) LP filters of the subframes, `voicing`
/// and `t_op` the open-loop pitch gains and lags. `exc_buf` is the reference's `exc_buf_rf`
/// (`exc_rf` starts at `L_EXC_MEM`) and `syn_buf` its `syn_buf_rf` (`syn_rf` starts at `M`).
///
#[allow(clippy::too_many_arguments)]
pub fn coder_acelp_rf(
    st: &mut EncoderState,
    coder_type: i16,
    a: &[i16],
    aq: &[i16],
    voicing: &[i16],
    t_op: &[i16],
    stab_fac: i16,
    target_bits: i16,
    rf_frame_type: i16,
    exc_buf: &mut [i16],
    syn_buf: &mut [i16],
    q_new: i16,
    shift: i16,
) {
    // Configure ACELP partial copy
    let _ = bits_alloc_config_acelp(
        target_bits,
        rf_frame_type,
        &mut st.acelp_cfg_rf,
        0,
        st.nb_subfr,
    );

    // Init Framing parameters
    let l_frame = st.l_frame;
    let frame_length = usize::try_from(l_frame).unwrap_or(0);

    // Initialize buffers: rescale ACELP memories, which were not scaled yet
    let xn_exp = sub(sub(15 + 1, q_new), shift);
    let q_xn = add(sub(q_new, 1), shift);
    let q_new_p5 = add(q_new, 5);

    // Reset phase dispersion
    if st.last_core > ACELP_CORE {
        st.rf_dm.prev_gain_code = 0;
        st.rf_dm.prev_gain_pit = [0; 6];
        st.rf_dm.prev_state = 0;
    }

    // calculate residual
    let mut i_subfr: usize = 0;
    while i_subfr < frame_length {
        residu3(
            &aq[i_subfr / SUBFR * (ORDER + 1)..],
            &st.buf_speech_enc_pe,
            st.speech_enc_pe + i_subfr,
            &mut exc_buf[EXC_MEMORY + i_subfr..],
            L_SUBFR,
            1,
        );
        i_subfr += SUBFR;
    }

    // Find and quantize mean_ener_code for gain quantizer
    let mut es_pred_rf: i16 = 0;
    if st.acelp_cfg_rf.nrg_mode > 0 {
        let (nrg_bits, no_ltp) = (
            st.acelp_cfg_rf.nrg_bits,
            i16::from(st.acelp_cfg_rf.nrg_mode > 1),
        );
        es_pred_enc(
            &mut es_pred_rf,
            &mut st.rf_indx_es_pred[0],
            l_frame,
            &exc_buf[EXC_MEMORY..],
            voicing,
            nrg_bits,
            no_ltp,
            q_new,
        );
    }

    let input = RfFrameInput {
        coder_type,
        a,
        aq,
        voicing,
        t_op,
        stab_fac,
        q_new,
        shift,
        xn_exp,
        q_xn,
        q_new_p5,
        l_frame,
        rf_frame_type,
        es_pred_rf,
    };
    let mut state = RfLoop {
        pitch: Mode2Pitch::default(),
        g_corr: AcelpCbkCorr::default(),
        res_save: exc_buf[EXC_MEMORY],
        n_subfr: 0,
        j_subfr: 0,
        gain_pit: 0,
        prev_gain_pit: 0,
        gain_code: 0,
        voice_fac: 0,
        past_gcode: 0,
        gain_inov: 0,
        code: [0; SUBFR],
        exc2: [0; SUBFR],
        exc_nelp: [0; L_FRAME as usize],
    };
    let mut syn2 = [0i16; L_DIV_MAX as usize];

    // Loop for every subframe in the analysis frame, as in `coder_acelp`
    let mut i_subfr: i16 = 0;
    while i_subfr < l_frame {
        coder_acelp_rf_subframe(st, &input, &mut state, exc_buf, syn_buf, &mut syn2, i_subfr);
        i_subfr = add(i_subfr, L_SUBFR);
    }
}

/// The excitation part of one subframe of `coder_acelp_rf` (the non-`RF_NELP` frame types): the
/// targets, the pitch, the innovation, the gains and the enhanced total excitation.
#[allow(clippy::too_many_lines)]
fn rf_subframe_excitation(
    st: &mut EncoderState,
    input: &RfFrameInput<'_>,
    state: &mut RfLoop,
    exc_buf: &mut [i16],
    syn_buf: &[i16],
    i_subfr: i16,
) {
    let RfFrameInput {
        coder_type,
        a,
        aq,
        voicing,
        t_op,
        stab_fac,
        q_new,
        shift,
        xn_exp,
        q_xn,
        q_new_p5,
        l_frame,
        rf_frame_type: _,
        es_pred_rf,
    } = *input;
    let subframe = usize::try_from(i_subfr).unwrap_or(0);
    let p_a = &a[state.j_subfr * (ORDER + 1)..];
    let p_aq = &aq[state.j_subfr * (ORDER + 1)..];
    let acelp_cfg_rf = st.acelp_cfg_rf.clone();
    let gains_mode = acelp_cfg_rf.gains_mode[subframe / SUBFR];

    let mut h1 = [0i16; SUBFR];
    let mut cn = [0i16; SUBFR];
    let mut xn = [0i16; SUBFR];
    let mut y1 = [0i16; SUBFR]; // filtered adaptive excitation
    let mut y2 = [0i16; SUBFR]; // filtered fixed excitation
    let code2 = [0i16; SUBFR];
    let y22 = [0i16; SUBFR];
    let mut gain_code_vect = [0i32; 2];

    // Restore exc[i_subfr] and save next exc[L_SUBFR+i_subfr]
    exc_buf[EXC_MEMORY + subframe] = state.res_save;
    state.res_save = exc_buf[EXC_MEMORY + SUBFR + subframe];

    // Find target for pitch search (xn[]), target for innovation search (cn[]) and impulse
    // response of the weighted synthesis filter (h1[]).
    find_targets(
        &st.buf_speech_enc_pe,
        st.speech_enc_pe,
        &syn_buf[subframe..subframe + ORDER],
        i_subfr,
        &mut st.rf_mem_w0,
        p_aq,
        &exc_buf[EXC_MEMORY..],
        L_SUBFR,
        p_a,
        st.preemph_fac,
        &mut xn,
        Some(&mut cn),
        &mut h1,
    );

    // Compute impulse response, h1[], of weighted synthesis filter
    scale_sig(&mut h1, L_SUBFR, add(1, shift)); // Q13+1-shift

    // scaling of xn[] to limit dynamic at 12 bits
    scale_sig(&mut xn, L_SUBFR, shift);

    // Gain clipping test to avoid unstable synthesis on frame erasure or in case of floating
    // point encoder & fixed p. decoder
    let clip_gain = mode2_gp_clip(
        voicing,
        i_subfr,
        coder_type,
        &xn,
        &mut st.rf_clip_var,
        L_SUBFR,
        q_xn,
    );

    // - find unity gain pitch excitation (adaptive codebook entry) with fractional interpolation.
    // - find filtered pitch exc. y1[]=exc[] convolved with h1[])
    // - compute pitch gain1
    if gains_mode == 0 {
        state.gain_pit = state.prev_gain_pit;
    }

    if acelp_cfg_rf.ltp_bits != 0 {
        let range = Mode2PitchRange {
            pit_min: st.pit_min,
            pit_fr1: st.pit_fr1,
            pit_fr1b: st.pit_fr1b,
            pit_fr2: st.pit_fr2,
            pit_max: st.pit_max,
            pit_res_max: st.pit_res_max,
        };
        // prm_rf = &st->rf_indx_pitch[0][nSubfr]
        let mut prm_at = state.n_subfr;
        let mut lp_select: i16 = 0;
        // Adaptive Codebook (GC and VC)
        mode2_pit_encode(
            acelp_cfg_rf.ltp_mode,
            i_subfr,
            st.rf_indx_pitch.as_flattened_mut(),
            &mut prm_at,
            exc_buf,
            EXC_MEMORY + subframe,
            t_op,
            &mut state.pitch,
            &h1,
            &xn,
            &range,
        );

        // find ACB excitation
        let mut rf_coder_type: i16 = 100;
        if gains_mode > 0 {
            rf_coder_type = gains_mode;
        }

        e_acelp_adaptive_codebook(
            exc_buf,
            EXC_MEMORY,
            state.pitch.t0,
            state.pitch.t0_frac,
            state.pitch.t0_res,
            st.pit_res_max,
            acelp_cfg_rf.ltf_mode,
            i_subfr,
            L_SUBFR,
            l_frame,
            &h1,
            clip_gain,
            &xn,
            &mut y1,
            &mut state.g_corr,
            st.rf_indx_pitch.as_flattened_mut(),
            &mut prm_at,
            &mut state.gain_pit,
            xn_exp,
            st.rf_mode,
            rf_coder_type,
            &mut lp_select,
        );

        if sub(acelp_cfg_rf.ltf_mode, NORMAL_OPERATION) == 0 {
            st.rf_indx_ltf_mode[0][state.n_subfr] = lp_select;
        }
    } else {
        // No adaptive codebook (UC)
        state.gain_pit = 0;
        state.g_corr.xy1 = 0;
        state.g_corr.xy1_e = 0;
        // set to 0x4000 instead of 0 to avoid assert failue in gain_enc : assert(coeff0 >= 0x4000)
        state.g_corr.y1y1 = 0x4000;
        state.g_corr.y1y1_e = 0;
        set16(&mut y1, 0, L_SUBFR);
        set16(&mut exc_buf[EXC_MEMORY + subframe..], 0, L_SUBFR);
        state.pitch.t0 = L_SUBFR;
        state.pitch.t0_frac = 0;
        state.pitch.t0_res = 1;
    }

    // Encode the algebraic innovation
    if acelp_cfg_rf.fixed_cdk_index[subframe / SUBFR] >= 0 {
        // prm_rf = &st->rf_indx_fcb[0][nSubfr]
        let mut prm_at = state.n_subfr;
        e_acelp_innovative_codebook(
            &exc_buf[EXC_MEMORY..],
            state.pitch.t0,
            state.pitch.t0_frac,
            state.pitch.t0_res,
            state.gain_pit,
            st.rf_tilt_code,
            acelp_cfg_rf.fixed_cdk_index[state.j_subfr],
            acelp_cfg_rf.formant_enh,
            i16::from(acelp_cfg_rf.formant_tilt),
            acelp_cfg_rf.formant_enh_num,
            acelp_cfg_rf.formant_enh_den,
            i16::from(acelp_cfg_rf.pitch_sharpening),
            i16::from(acelp_cfg_rf.pre_emphasis),
            i16::from(acelp_cfg_rf.phase_scrambling),
            i_subfr,
            p_aq,
            &h1,
            &xn,
            &cn,
            &y1,
            &mut y2,
            st.acelp_autocorr,
            st.rf_indx_fcb.as_flattened_mut(),
            &mut prm_at,
            &mut state.code,
            shift,
            st.l_frame,
            st.last_l_frame,
            st.total_brate,
            &mut st.stl,
        );
    } else {
        set16(&mut state.code, 0, L_SUBFR);
        set16(&mut y2, 0, L_SUBFR);
    }

    if sub(i_subfr, sub(l_frame, L_SUBFR)) < 0 {
        e_acelp_xy2_corr(&xn, &y1, &y2, &mut state.g_corr, L_SUBFR, q_xn);

        let g_corr = &mut state.g_corr;
        g_corr.y2y2_e = sub(g_corr.y2y2_e, 18); // -18 (y2*y2: Q9*Q9)
        g_corr.xy2_e = sub(g_corr.xy2_e, add(q_xn, 9)); // -(Q_xn+9) (xn: Q_xn y2: Q9)
        g_corr.y1y2_e = sub(g_corr.y1y2_e, add(q_xn, 9)); // -(Q_xn+9) (y1: Q_xn y2: Q9)
        g_corr.xx_e = sub(g_corr.xx_e, add(q_xn, q_xn)); // -(Q_xn+Q_xn) (xn: Q_xn)

        // Add Gaussian excitation: none in the partial copy
        let mut gain_code2: i32 = 0;

        // - Compute the fixed codebook gain
        // - quantize fixed codebook gain
        if gains_mode != 0 {
            // prm_rf = &st->rf_indx_gain[0][nSubfr]
            let mut prm_at = state.n_subfr;
            encode_acelp_gains(
                &state.code,
                acelp_cfg_rf.gains_mode[state.j_subfr],
                es_pred_rf,
                clip_gain,
                &state.g_corr,
                &mut state.gain_pit,
                &mut state.gain_code,
                st.rf_indx_gain.as_flattened_mut(),
                &mut prm_at,
                &mut state.past_gcode,
                &mut state.gain_inov,
                L_SUBFR,
                &code2,
                &mut gain_code2,
                st.flag_noisy_speech_snr,
            );
        }

        gp_clip_test_gain_pit(st.core_brate, state.gain_pit, &mut st.rf_clip_var);

        gain_code_vect[0] = state.gain_code;
        gain_code_vect[1] = state.gain_code;

        // voice factor (for pitch enhancement)
        e_util_voice_factor(
            &exc_buf[EXC_MEMORY..],
            i_subfr,
            &state.code,
            state.gain_pit,
            state.gain_code,
            &mut state.voice_fac,
            &mut st.rf_tilt_code,
            L_SUBFR,
            i16::from(acelp_cfg_rf.voice_tilt),
            q_new,
            shift,
        );

        // Update memory of the weighting filter:
        // rf_mem_w0 = xn[L_SUBFR-1] - (gain_pit*y1[L_SUBFR-1]) - (gain_code*y2[L_SUBFR-1]);
        let mut l_tmp = mpy_32_16_1(state.gain_code, y2[SUBFR - 1]);
        l_tmp = l_shl(l_tmp, add(5, q_xn));
        l_tmp = l_mac(l_tmp, y1[SUBFR - 1], state.gain_pit);
        // Add Gaussian contribution
        let mut l_tmp2 = mpy_32_16_1(gain_code2, y22[SUBFR - 1]);
        l_tmp2 = l_shl(l_tmp2, add(5, q_xn));
        l_tmp = l_add(l_tmp, l_tmp2);
        st.rf_mem_w0 = sub(xn[SUBFR - 1], round_word(l_shl(l_tmp, 1)));
        st.rf_mem_w0 = shr(st.rf_mem_w0, shift); // Qnew-1

        // Find the total excitation.
        let mut tmp2 = shr(L_SUBFR, 1);
        for vector_gain in gain_code_vect {
            for i in usize::try_from(sub(tmp2, shr(L_SUBFR, 1))).unwrap_or(0)
                ..usize::try_from(tmp2).unwrap_or(0)
            {
                // code in Q9, gain_pit in Q14; exc Q_new
                let mut l_tmp = mpy_32_16_1(gain_code2, code2[i]);
                l_tmp = l_shl(l_tmp, q_new_p5);
                l_tmp = l_mac(l_tmp, state.gain_pit, exc_buf[EXC_MEMORY + subframe + i]);
                state.exc2[i] = round_word(l_shl(l_tmp, 1));

                let l_tmp2 = mpy_32_16_1(vector_gain, state.code[i]);
                let l_tmp2 = l_shl(l_tmp2, q_new_p5);
                l_tmp = l_add(l_tmp, l_tmp2);
                l_tmp = l_shl(l_tmp, 1); // saturation can occur here
                exc_buf[EXC_MEMORY + subframe + i] = round_word(l_tmp);
            }
            tmp2 = L_SUBFR;
        }

        // Enhance the excitation
        e_util_enhancer(
            state.voice_fac,
            stab_fac,
            state.past_gcode,
            state.gain_inov,
            &mut st.rf_gc_threshold,
            &mut state.code,
            &mut state.exc2,
            state.gain_pit,
            &mut st.rf_dm.prev_gain_code,
            &mut st.rf_dm.prev_gain_pit,
            &mut st.rf_dm.prev_state,
            coder_type,
            acelp_cfg_rf.fixed_cdk_index[state.j_subfr],
            L_SUBFR,
            l_frame,
            q_new,
        );
    }
}

/// One subframe of `coder_acelp_rf`: the excitation of the subframe, then its synthesis (every
/// subframe but the last of an `RF_NELP` frame, see [`coder_acelp_rf`]).
fn coder_acelp_rf_subframe(
    st: &mut EncoderState,
    input: &RfFrameInput<'_>,
    state: &mut RfLoop,
    exc_buf: &mut [i16],
    syn_buf: &mut [i16],
    syn2: &mut [i16],
    i_subfr: i16,
) {
    let subframe = usize::try_from(i_subfr).unwrap_or(0);
    let p_aq = &input.aq[state.j_subfr * (ORDER + 1)..];
    let nelp = sub(input.rf_frame_type, RF_NELP) == 0;

    if nelp {
        // full frame nelp partial copy encoding
        if i_subfr == 0 {
            let mut q_new = input.q_new;
            let residual: [i16; L_FRAME as usize] = exc_buf
                [EXC_MEMORY..EXC_MEMORY + L_FRAME as usize]
                .try_into()
                .unwrap_or([0; L_FRAME as usize]);
            nelp_encoder(st, &residual, &mut state.exc_nelp, &mut q_new, 0);
        }
        state
            .exc2
            .copy_from_slice(&state.exc_nelp[subframe..subframe + SUBFR]);
        // the reference copies to the start of the excitation, not to the subframe
        exc_buf[EXC_MEMORY..EXC_MEMORY + SUBFR]
            .copy_from_slice(&state.exc_nelp[subframe..subframe + SUBFR]);
    } else {
        rf_subframe_excitation(st, input, state, exc_buf, syn_buf, i_subfr);
    }

    // no synthesis for the last subframe of an RF_NELP frame
    if nelp && sub(i_subfr, sub(input.l_frame, L_SUBFR)) >= 0 {
        return;
    }

    // compute the synthesis speech
    e_util_synthesis(
        1,
        p_aq,
        &state.exc2,
        &mut syn2[subframe..],
        L_SUBFR,
        &mut st.rf_mem_syn2,
        1,
        M,
    );

    // the filter memory is the M samples of syn[] before the subframe, which the synthesis does
    // not write (the output starts at syn[i_subfr])
    let mut memory = [0i16; ORDER];
    memory.copy_from_slice(&syn_buf[subframe..subframe + ORDER]);
    e_util_synthesis(
        1,
        p_aq,
        &exc_buf[EXC_MEMORY + subframe..],
        &mut syn_buf[ORDER + subframe..],
        L_SUBFR,
        &mut memory,
        0,
        M,
    );

    // Update
    state.n_subfr += 1;
    st.gain_code[state.j_subfr] = state.gain_code;
    state.j_subfr += 1;

    // copy current gain for next subframe use, in case there is no explicit encoding
    state.prev_gain_pit = state.gain_pit;
}

/// `reset_rf_indices`: clear the partial copy's indices and memories.
pub fn reset_rf_indices(st: &mut EncoderState) {
    // since this function is called every frame this will happen even for a SID frame, hence
    // treating it as GSC frame, i.e no RF encoding
    st.rf_frame_type = 0;
    st.rf_mem_w0 = 0;
    set16(&mut st.rf_clip_var, 0, 6);
    st.rf_tilt_code = 0;
    set16(&mut st.rf_mem_syn2, 0, M);
    st.rf_dm.prev_state = 0;
    st.rf_dm.prev_gain_code = 0;
    st.rf_dm.prev_gain_pit[..6].fill(0);
    st.rf_gc_threshold = 0;
    set16(&mut st.rf_tilt_buf, 0, NB_SUBFR16K);
    st.rf_target_bits = 0;
    st.rf_target_bits_write = 0;
    st.rf_tcxltp_pitch_int_past = st.l_frame;
    st.rf_last_tns_active = 0;
    st.rf_second_last_tns_active = 0;
    st.rf_second_last_core = 0;
    for i in 0..MAX_RF_FEC_OFFSET as usize {
        st.rf_indx_frametype[i] = RF_NO_DATA;
        st.rf_targetbits_buff[i] = 6;
        st.rf_indx_lsf[i][0] = 0;
        st.rf_indx_lsf[i][1] = 0;
        st.rf_indx_lsf[i][2] = 0;
        st.rf_indx_es_pred[i] = 0;
        st.rf_indx_nelp_fid[i] = 0;
        st.rf_indx_nelp_i_g1[i] = 0;
        st.rf_indx_nelp_i_g2[i][0] = 0;
        st.rf_indx_nelp_i_g2[i][1] = 0;
        for j in 0..NB_SUBFR16K as usize {
            st.rf_indx_ltf_mode[i][j] = 0;
            st.rf_indx_pitch[i][j] = 0;
            st.rf_indx_fcb[i][j] = 0;
            st.rf_indx_gain[i][j] = 0;
        }
        st.rf_clas[i] = UNVOICED_CLAS;
        st.rf_gain_tcx[i] = 0;
        st.rf_tcxltp_param[i] = 0;
        st.rf_indx_tbe_gain_fr[i] = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resets_the_partial_copy_to_no_data() {
        let mut st = Box::new(EncoderState::zeroed());
        st.l_frame = 320;
        st.rf_indx_frametype.fill(1);
        st.rf_targetbits_buff.fill(1);
        st.rf_indx_pitch[1][2] = 9;
        reset_rf_indices(&mut st);
        assert!(st.rf_indx_frametype.iter().all(|&t| t == RF_NO_DATA));
        assert!(st.rf_targetbits_buff.iter().all(|&t| t == 6));
        assert_eq!(st.rf_indx_pitch[1][2], 0);
        assert_eq!(st.rf_tcxltp_pitch_int_past, 320);
        assert!(st.rf_clas.iter().all(|&c| c == UNVOICED_CLAS));
    }
}
