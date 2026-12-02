//! TS 26.442 `lib_enc/cod_ace.c`: the ACELP coder of the LPD (MODE2) core (TS 26.445 §5.3.3.1):
//! per subframe the targets, the adaptive codebook (closed-loop pitch search), the algebraic
//! codebook, the gain quantisation and the synthesis, then the ZIR at the end of the frame for a
//! following TCX frame.
//!
//! The reference's `LPDmem` and `hPlc_Ext` arguments are always the encoder's own
//! `st->LPDmem` and `st->plcExt` (the only call is `core_encode_openloop`), and `acelp_cfg` is
//! `st->acelp_cfg`, so all three are used through `st`. `speech` and `synth` are `st->speech_enc_pe`
//! and `st->synth`.
//!
//! `Overflow`: nothing here reads it. `Carry`: the pulse indexing and the formant-tilt branch of the
//! code shaping read it, through `st.stl`.

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{ACELP_CORE, L_DIV_MAX, L_EXC_MEM, L_FRAME, L_SUBFR, L_SYN_MEM, M};
use crate::evs::com::basop_util::buffer_copy_fx;
use crate::evs::com::bits_alloc::bits_alloc_config_acelp;
use crate::evs::com::deemph::e_util_deemph2;
use crate::evs::com::enhancer::e_util_enhancer;
use crate::evs::com::est_tilt::e_util_voice_factor;
use crate::evs::com::residu::residu3;
use crate::evs::com::swb_tbe_com::{prep_tbe_exc, tbe_celp_exc};
use crate::evs::com::syn_filt::e_util_synthesis;
use crate::evs::com::tools::{copy, scale_sig, set16};
use crate::evs::enc::cod_uv::gauss_l2;
use crate::evs::enc::enc_acelp::{
    e_acelp_adaptive_codebook, e_acelp_innovative_codebook, e_acelp_xy2_corr, AcelpCbkCorr,
};
use crate::evs::enc::find_tar::find_targets;
use crate::evs::enc::gain_enc::es_pred_enc;
use crate::evs::enc::gp_clip::{gp_clip_test_gain_pit, mode2_gp_clip};
use crate::evs::enc::pit_enc::{mode2_pit_encode, Mode2Pitch, Mode2PitchRange};
use crate::evs::enc::q_gain2p::encode_acelp_gains;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{add, div_s, l_add, l_mac, l_shl, round_word, shl, shr, sub};

const SUBFR: usize = L_SUBFR as usize;
const ORDER: usize = M as usize;
const EXC_MEMORY: usize = L_EXC_MEM as usize;
const FRAME_MAX: usize = L_DIV_MAX as usize;

/// The inputs of one `coder_acelp` frame that the subframe loop only reads, with the scalings
/// derived from `Q_new` and `shift`.
struct FrameInput<'a> {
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
    es_pred: i16,
}

/// The buffers `coder_acelp` works in: the excitation (`exc[-L_EXC_MEM..=L_frame]`), the synthesis
/// (`syn[-M..L_frame + L_DIV_MAX / 2]`) and the post-processed synthesis of the frame.
struct FrameBuffers {
    exc_buf: [i16; EXC_MEMORY + FRAME_MAX + 1],
    syn_buf: [i16; ORDER + FRAME_MAX + FRAME_MAX / 2],
    syn2: [i16; FRAME_MAX],
}

/// What the subframe loop carries from one subframe to the next.
struct LoopState {
    pitch: Mode2Pitch,
    error: i16,
    res_save: i16,
    prm_at: usize,
    g_corr: AcelpCbkCorr,
}

/// `coder_acelp`: encode an ACELP frame of the LPD core; returns 0 (the reference's "SEGSNR for
/// the CL decision" is never computed).
///
/// `a` / `aq` are the weighted and the quantised LP filters of the subframes (`M + 1` each, as
/// `Aw` / `A_q` of `core_encode_openloop`), `voicing` and `t_op` the open-loop pitch gains and
/// lags, `prm` the parameter array the frame's ACELP indices are written to (from its start),
/// `target_bits` the bits left for the ACELP frame. `pitch_buf` / `voice_factors` receive the
/// pitch and voicing of each subframe and `bwe_exc` (`bwe_exc_at` the index of the reference's
/// pointer, the excitation before it being read) the TBE excitation when `st.igf` is set.
///
/// Updates the LPD memories, the pitch clipping memory, the phase dispersion memory and the
/// bass post-filter inputs (`bpf_T`, `bpf_gainT`) of `st`.
#[allow(clippy::too_many_arguments)]
pub fn coder_acelp(
    st: &mut EncoderState,
    coder_type: i16,
    a: &[i16],
    aq: &[i16],
    voicing: &[i16],
    t_op: &[i16],
    prm: &mut [i16],
    stab_fac: i16,
    target_bits: i16,
    q_new: i16,
    shift: i16,
    pitch_buf: &mut [i16],
    voice_factors: &mut [i16],
    bwe_exc: &mut [i16],
    bwe_exc_at: usize,
) -> i16 {
    let mut buffers = FrameBuffers {
        exc_buf: [0; EXC_MEMORY + FRAME_MAX + 1],
        syn_buf: [0; ORDER + FRAME_MAX + FRAME_MAX / 2],
        syn2: [0; FRAME_MAX],
    };

    // Configure ACELP
    st.lp_dmem.nbits = bits_alloc_config_acelp(
        target_bits,
        coder_type,
        &mut st.acelp_cfg,
        i16::from(st.narrow_band),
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
        st.dm.prev_gain_code = 0;
        st.dm.prev_gain_pit = [0; 6];
        st.dm.prev_state = 0;
    }

    // set excitation memory
    buffers.exc_buf[..EXC_MEMORY].copy_from_slice(&st.lp_dmem.old_exc[..EXC_MEMORY]);
    buffers.exc_buf[EXC_MEMORY + frame_length] = 0;

    // Init syn buffer
    buffers.syn_buf[..ORDER].copy_from_slice(&st.lp_dmem.mem_syn);

    // calculate residual
    let mut i_subfr: usize = 0;
    while i_subfr < frame_length {
        residu3(
            &aq[i_subfr / SUBFR * (ORDER + 1)..],
            &st.buf_speech_enc_pe,
            st.speech_enc_pe + i_subfr,
            &mut buffers.exc_buf[EXC_MEMORY + i_subfr..],
            L_SUBFR,
            1,
        );
        i_subfr += SUBFR;
    }

    // Find and quantize mean_ener_code for gain quantizer
    let mut prm_at = 0usize;
    let mut es_pred: i16 = 0;
    if st.acelp_cfg.nrg_mode > 0 {
        let (nrg_bits, no_ltp) = (st.acelp_cfg.nrg_bits, i16::from(st.acelp_cfg.nrg_mode > 1));
        es_pred_enc(
            &mut es_pred,
            &mut prm[prm_at],
            l_frame,
            &buffers.exc_buf[EXC_MEMORY..],
            voicing,
            nrg_bits,
            no_ltp,
            q_new,
        );
        prm_at += 1;
    }

    let last_subframe = if sub(l_frame, L_FRAME) == 0 { 2 } else { 3 };
    copy(
        &aq[last_subframe * (ORDER + 1)..],
        &mut st.cur_sub_aq,
        M + 1,
    );

    let input = FrameInput {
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
        es_pred,
    };
    let mut state = LoopState {
        pitch: Mode2Pitch::default(),
        error: 0,
        res_save: buffers.exc_buf[EXC_MEMORY],
        prm_at,
        g_corr: AcelpCbkCorr::default(),
    };

    // Loop for every subframe in the analysis frame, to find the pitch and innovation parameters:
    //  - compute impulse response of weighted synthesis filter (h1[])
    //  - compute the target signal for pitch search
    //  - find the closed-loop pitch parameters and encode the pitch delay
    //  - update the impulse response h1[] by including fixed-gain pitch
    //  - find target vector for codebook search, correlation with the impulse response
    //  - codebook search and encode codebook address
    //  - VQ of pitch and codebook gains
    //  - find synthesis speech and update states of weighting filter
    let mut j_subfr = 0usize;
    let mut i_subfr: i16 = 0;
    while i_subfr < l_frame {
        coder_acelp_subframe(
            st,
            &input,
            &mut buffers,
            &mut state,
            prm,
            i_subfr,
            j_subfr,
            pitch_buf,
            voice_factors,
            bwe_exc,
            bwe_exc_at,
        );
        i_subfr = add(i_subfr, L_SUBFR);
        j_subfr += 1;
    }
    let last_aq = &aq[(j_subfr - 1) * (ORDER + 1)..];

    // Update LPD memory
    st.lp_dmem
        .old_exc
        .copy_from_slice(&buffers.exc_buf[frame_length..frame_length + EXC_MEMORY]);
    st.lp_dmem
        .mem_syn
        .copy_from_slice(&buffers.syn_buf[frame_length..frame_length + ORDER]);
    let syn_memory = L_SYN_MEM as usize;
    st.lp_dmem
        .mem_syn_r
        .copy_from_slice(&buffers.syn_buf[ORDER + frame_length - syn_memory..ORDER + frame_length]);

    st.plc_ext.q_exp = sub(q_new, st.plc_ext.q_new);
    st.plc_ext.q_new = q_new;
    st.plc_ext
        .old_exc_qold
        .copy_from_slice(&buffers.exc_buf[frame_length - 8..frame_length]);

    // ZIR at the end of the ACELP frame (for TCX)
    let syn = &mut buffers.syn_buf[ORDER..];
    syn[..frame_length].copy_from_slice(&buffers.syn2[..frame_length]);
    let mut tmp = st.lp_dmem.syn[ORDER];
    e_util_deemph2(sub(q_new, 1), syn, st.preemph_fac, l_frame, &mut tmp);

    buffer_copy_fx(
        &syn[frame_length - frame_length / 2..],
        &mut st.lp_dmem.txnq,
        shr(l_frame, 1),
        0,  // Qf_syn
        -1, // Qf_Txnq
        0,  // Q_syn
        0,  // Q_Txnq
    );
    st.lp_dmem
        .syn
        .copy_from_slice(&syn[frame_length - ORDER - 1..frame_length]); // Q0
    let synth_at = st.synth;
    st.buf_synth[synth_at..synth_at + frame_length].copy_from_slice(&syn[..frame_length]);

    // Update MODE1
    st.old_aq_12_8.copy_from_slice(&last_aq[..=ORDER]);
    st.old_es_pred = es_pred;

    0
}

/// One subframe of `coder_acelp`: see the module and [`coder_acelp`].
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn coder_acelp_subframe(
    st: &mut EncoderState,
    input: &FrameInput<'_>,
    buffers: &mut FrameBuffers,
    state: &mut LoopState,
    prm: &mut [i16],
    i_subfr: i16,
    j_subfr: usize,
    pitch_buf: &mut [i16],
    voice_factors: &mut [i16],
    bwe_exc: &mut [i16],
    bwe_exc_at: usize,
) {
    let FrameInput {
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
        es_pred,
    } = *input;
    let subframe = usize::try_from(i_subfr).unwrap_or(0);
    let p_a = &a[j_subfr * (ORDER + 1)..];
    let p_aq = &aq[j_subfr * (ORDER + 1)..];
    let acelp_cfg = st.acelp_cfg.clone();

    let mut h1 = [0i16; SUBFR]; // weighted impulse response of LP
    let mut code = [0i16; SUBFR];
    let mut cn = [0i16; SUBFR];
    let mut xn = [0i16; SUBFR];
    let mut y1 = [0i16; SUBFR]; // filtered adaptive excitation
    let mut y2 = [0i16; SUBFR]; // filtered fixed excitation
    let mut exc2 = [0i16; SUBFR];
    let mut code2 = [0i16; SUBFR];
    let mut y22 = [0i16; SUBFR]; // filtered gaussian excitation
    let mut gain_pit: i16 = 0;
    let mut voice_fac: i16 = 0;
    let mut gain_code: i32 = 0;
    let mut gain_code2: i32 = 0;
    let mut past_gcode: i32 = 0;
    let mut gain_inov: i16 = 0;
    let mut dummy: i16 = 0;
    let mut gain_code_vect = [0i32; 2];

    // Restore exc[i_subfr] and save next exc[L_SUBFR+i_subfr]
    buffers.exc_buf[EXC_MEMORY + subframe] = state.res_save;
    state.res_save = buffers.exc_buf[EXC_MEMORY + SUBFR + subframe];

    // Find target for pitch search (xn[]), target for innovation search (cn[]) and impulse
    // response of the weighted synthesis filter (h1[]).
    find_targets(
        &st.buf_speech_enc_pe,
        st.speech_enc_pe,
        &buffers.syn_buf[subframe..subframe + ORDER],
        i_subfr,
        &mut st.lp_dmem.mem_w0,
        p_aq,
        &buffers.exc_buf[EXC_MEMORY..],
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
        &mut st.clip_var,
        L_SUBFR,
        q_xn,
    );

    // - find unity gain pitch excitation (adaptive codebook entry) with fractional interpolation.
    // - find filtered pitch exc. y1[]=exc[] convolved with h1[])
    // - compute pitch gain1
    if acelp_cfg.ltp_bits != 0 {
        // Adaptive Codebook (GC and VC)
        let range = Mode2PitchRange {
            pit_min: st.pit_min,
            pit_fr1: st.pit_fr1,
            pit_fr1b: st.pit_fr1b,
            pit_fr2: st.pit_fr2,
            pit_max: st.pit_max,
            pit_res_max: st.pit_res_max,
        };
        mode2_pit_encode(
            acelp_cfg.ltp_mode,
            i_subfr,
            prm,
            &mut state.prm_at,
            &buffers.exc_buf,
            EXC_MEMORY + subframe,
            t_op,
            &mut state.pitch,
            &h1,
            &xn,
            &range,
        );

        let mut lp_select = dummy;
        e_acelp_adaptive_codebook(
            &mut buffers.exc_buf,
            EXC_MEMORY,
            state.pitch.t0,
            state.pitch.t0_frac,
            state.pitch.t0_res,
            st.pit_res_max,
            acelp_cfg.ltf_mode,
            i_subfr,
            L_SUBFR,
            l_frame,
            &h1,
            clip_gain,
            &xn,
            &mut y1,
            &mut state.g_corr,
            prm,
            &mut state.prm_at,
            &mut gain_pit,
            xn_exp,
            0,
            0,
            &mut lp_select,
        );
        dummy = lp_select;
    } else {
        // No adaptive codebook (UC)
        gain_pit = 0;
        state.g_corr.xy1 = 0;
        state.g_corr.xy1_e = 0;
        state.g_corr.y1y1 = 0;
        state.g_corr.y1y1_e = 0;
        set16(&mut y1, 0, L_SUBFR);
        set16(&mut buffers.exc_buf[EXC_MEMORY + subframe..], 0, L_SUBFR);
        state.pitch.t0 = L_SUBFR;
        state.pitch.t0_frac = 0;
        state.pitch.t0_res = 1;
    }
    let _ = dummy;
    let (t0, t0_frac, t0_res) = (state.pitch.t0, state.pitch.t0_frac, state.pitch.t0_res);

    if st.igf != 0 {
        tbe_celp_exc(
            l_frame,
            i_subfr,
            t0,
            t0_frac,
            &mut state.error,
            bwe_exc,
            bwe_exc_at,
        );
    }

    pitch_buf[subframe / SUBFR] = shl(add(shl(t0, 2), t0_frac), 4);

    // Encode the algebraic innovation
    e_acelp_innovative_codebook(
        &buffers.exc_buf[EXC_MEMORY..],
        t0,
        t0_frac,
        t0_res,
        gain_pit,
        st.lp_dmem.tilt_code,
        acelp_cfg.fixed_cdk_index[j_subfr],
        acelp_cfg.formant_enh,
        i16::from(acelp_cfg.formant_tilt),
        acelp_cfg.formant_enh_num,
        acelp_cfg.formant_enh_den,
        i16::from(acelp_cfg.pitch_sharpening),
        i16::from(acelp_cfg.pre_emphasis),
        i16::from(acelp_cfg.phase_scrambling),
        i_subfr,
        p_aq,
        &h1,
        &xn,
        &cn,
        &y1,
        &mut y2,
        st.acelp_autocorr,
        prm,
        &mut state.prm_at,
        &mut code,
        shift,
        st.l_frame,
        st.last_l_frame,
        st.total_brate,
        &mut st.stl,
    );

    e_acelp_xy2_corr(&xn, &y1, &y2, &mut state.g_corr, L_SUBFR, q_xn);

    let g_corr = &mut state.g_corr;
    g_corr.y2y2_e = sub(g_corr.y2y2_e, 18); // -18 (y2*y2: Q9*Q9)
    g_corr.xy2_e = sub(g_corr.xy2_e, add(q_xn, 9)); // -(Q_xn+9) (xn: Q_xn y2: Q9)
    g_corr.y1y2_e = sub(g_corr.y1y2_e, add(q_xn, 9)); // -(Q_xn+9) (y1: Q_xn y2: Q9)
    g_corr.xx_e = sub(g_corr.xx_e, add(q_xn, q_xn)); // -(Q_xn+Q_xn) (xn: Q_xn)

    // Add Gaussian excitation
    if sub(acelp_cfg.gains_mode[j_subfr], 7) == 0 {
        gauss_l2(
            &h1,
            &mut code2,
            &y2,
            &mut y22,
            &mut gain_code2,
            g_corr,
            gain_pit,
            st.lp_dmem.tilt_code,
            p_aq,
            acelp_cfg.formant_enh_num,
            &mut st.seed_acelp,
            shift,
            &mut st.stl,
        );
    } else {
        gain_code2 = 0;
        set16(&mut code2, 0, L_SUBFR);
        set16(&mut y22, 0, L_SUBFR);
    }

    // - Compute the fixed codebook gain
    // - quantize fixed codebook gain
    encode_acelp_gains(
        &code,
        acelp_cfg.gains_mode[j_subfr],
        es_pred,
        clip_gain,
        g_corr,
        &mut gain_pit,
        &mut gain_code,
        prm,
        &mut state.prm_at,
        &mut past_gcode,
        &mut gain_inov,
        L_SUBFR,
        &code2,
        &mut gain_code2,
        st.flag_noisy_speech_snr,
    );

    gp_clip_test_gain_pit(st.core_brate, gain_pit, &mut st.clip_var);

    gain_code_vect[0] = gain_code;
    gain_code_vect[1] = gain_code;

    // voice factor (for pitch enhancement)
    e_util_voice_factor(
        &buffers.exc_buf[EXC_MEMORY..],
        i_subfr,
        &code,
        gain_pit,
        gain_code,
        &mut voice_fac,
        &mut st.lp_dmem.tilt_code,
        L_SUBFR,
        i16::from(acelp_cfg.voice_tilt),
        q_new,
        shift,
    );

    st.rf_tilt_buf[subframe / SUBFR] = st.lp_dmem.tilt_code;

    // Update memory of the weighting filter:
    // mem_w0 = xn[L_SUBFR-1] - (gain_pit*y1[L_SUBFR-1]) - (gain_code*y2[L_SUBFR-1]);
    let mut l_tmp = mpy_32_16_1(gain_code, y2[SUBFR - 1]);
    l_tmp = l_shl(l_tmp, add(5, q_xn));
    l_tmp = l_mac(l_tmp, y1[SUBFR - 1], gain_pit);
    // Add Gaussian contribution
    let mut l_tmp2 = mpy_32_16_1(gain_code2, y22[SUBFR - 1]);
    l_tmp2 = l_shl(l_tmp2, add(5, q_xn));
    l_tmp = l_add(l_tmp, l_tmp2);
    st.lp_dmem.mem_w0 = sub(xn[SUBFR - 1], round_word(l_shl(l_tmp, 1)));
    st.lp_dmem.mem_w0 = shr(st.lp_dmem.mem_w0, shift); // Qnew-1

    // Find the total excitation.
    let mut tmp2 = shr(L_SUBFR, 1);
    for vector_gain in gain_code_vect {
        for i in usize::try_from(sub(tmp2, shr(L_SUBFR, 1))).unwrap_or(0)
            ..usize::try_from(tmp2).unwrap_or(0)
        {
            // code in Q9, gain_pit in Q14; exc Q_new
            let mut l_tmp = mpy_32_16_1(gain_code2, code2[i]);
            l_tmp = l_shl(l_tmp, q_new_p5);
            l_tmp = l_mac(l_tmp, gain_pit, buffers.exc_buf[EXC_MEMORY + subframe + i]);
            exc2[i] = round_word(l_shl(l_tmp, 1));

            let l_tmp2 = mpy_32_16_1(vector_gain, code[i]);
            let l_tmp2 = l_shl(l_tmp2, q_new_p5);
            l_tmp = l_add(l_tmp, l_tmp2);
            l_tmp = l_shl(l_tmp, 1); // saturation can occur here
            buffers.exc_buf[EXC_MEMORY + subframe + i] = round_word(l_tmp);
        }
        tmp2 = L_SUBFR;
    }

    // Prepare TBE excitation
    if st.igf != 0 {
        prep_tbe_exc(
            l_frame,
            i_subfr,
            gain_pit,
            gain_code,
            &code,
            voice_fac,
            &mut voice_factors[subframe / SUBFR],
            &mut bwe_exc[bwe_exc_at..],
            0,
            &[0i16; SUBFR],
            q_new,
            t0,
            t0_frac,
            coder_type,
            st.core_brate,
        );
    }

    // Enhance the excitation
    e_util_enhancer(
        voice_fac,
        stab_fac,
        past_gcode,
        gain_inov,
        &mut st.lp_dmem.gc_threshold,
        &mut code,
        &mut exc2,
        gain_pit,
        &mut st.dm.prev_gain_code,
        &mut st.dm.prev_gain_pit,
        &mut st.dm.prev_state,
        coder_type,
        acelp_cfg.fixed_cdk_index[j_subfr],
        L_SUBFR,
        l_frame,
        q_new,
    );

    // compute the synthesis speech
    e_util_synthesis(
        1,
        p_aq,
        &exc2,
        &mut buffers.syn2[subframe..],
        L_SUBFR,
        &mut st.lp_dmem.mem_syn2,
        1,
        M,
    );

    // Save data for BPF
    // bpf_T[j_subfr] = (int)((float)T0+(float)T0_frac/(float)T0_res+0.5f);
    st.bpf_t[j_subfr] = add(t0, shr(div_s(t0_frac, t0_res), 14));
    st.bpf_gain_t[j_subfr] = gain_pit;

    // the filter memory is the M samples of syn[] before the subframe, which the synthesis does
    // not write (the output starts at syn[i_subfr])
    let mut memory = [0i16; ORDER];
    memory.copy_from_slice(&buffers.syn_buf[subframe..subframe + ORDER]);
    e_util_synthesis(
        1,
        p_aq,
        &buffers.exc_buf[EXC_MEMORY + subframe..],
        &mut buffers.syn_buf[ORDER + subframe..],
        L_SUBFR,
        &mut memory,
        0,
        M,
    );

    // Update
    st.plc_ext.t0_4th = t0;
    st.gain_code[j_subfr] = gain_code;
}
