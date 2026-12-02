//! TS 26.442 `lib_enc/gs_enc_fx.c`: the generic audio signal coder (GSC) for audio and inactive
//! frames at low rates (TS 26.445 §5.2.3.5): a pitch contribution in the time domain, then the
//! spectrum of the residual that the pitch contribution does not explain, coded in the DCT domain
//! by band gains and PVQ with the rest noise-filled.

use crate::evs::cnst::{
    ACELP_13K20, ACELP_8K00, ACELP_9K60, ACELP_CORE, AUDIO, GENERIC, GSC_NF_STEPS, GSF_NF_DELTA_FX,
    INACTIVE, IND_ES_PRED, IND_GSC_ATTACK, IND_GSC_SWB_SPEECH, IND_HF_NOISE, IND_NOISE_LEVEL,
    IND_UNUSED, L_FRAME, L_FRAME8K, L_SUBFR, M, MAX_LT, MBANDS_GN, MIN_DYNAMIC_FX, NB, NB_SFM,
    NB_SUBFR, NOISE_LEVEL_SP0, NOISE_LEVEL_SP2, NOISE_LEVEL_SP3, Q_PVQ_OUT, SWNB_SUBFR, UNVOICED,
};
use crate::evs::com::bitstream::{bit_alloc_idx, push_indice};
use crate::evs::com::edct::{edct_16fx, edct_16fx_in_place};
use crate::evs::com::gs_bitallocation::bands_and_bit_alloc;
use crate::evs::com::gs_gains::{ener_per_band_comp, gsc_gain_q};
use crate::evs::com::gs_noisefill::{freq_dnw_scaling, highband_exc_dct_in};
use crate::evs::com::gs_preech::pre_echo_att;
use crate::evs::com::swb_tbe_com::interp_code_5over2;
use crate::evs::com::syn_filt::syn_filt_s;
use crate::evs::com::tools::{copy, scale_sig, set16, usquant, vr_subt};
use crate::evs::enc::enc_pit_exc::enc_pit_exc;
use crate::evs::enc::eval_pit_contr::pit_exc_contribution_len;
use crate::evs::enc::gain_enc::es_pred_enc;
use crate::evs::enc::pvq_core_enc::pvq_core_enc;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    ES_PRED_BITS_TBL, GSC_SFM_END, GSC_SFM_SIZE, GSC_SFM_START, MFREQ_BINDIV_LOC_FX,
};
use crate::itu::basic_ops::{
    abs_s, add, div_s, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_shr_r, mult_r, norm_l,
    round_word, shl, shr, sub,
};
use crate::itu::stl2009::l_mult0;

/// `encod_audio_fx`: encode an audio (AC) frame, or an inactive one at the lower rates, with the
/// GSC. `speech` (`speech_at` the index of the reference's `speech[0]`, the history before it
/// being read), `aw`, `aq`, `t_op`, `voicing` and `res` are the frame's inputs, `synth` the core
/// synthesis, `exc` (from `exc_at`, the history before it being read) the excitation, `pitch_buf`
/// the floating pitch per subframe, `voice_factors` the voicing factors, `bwe_exc` (the frame's
/// start) the excitation for the TBE, `tmp_noise` the noise energy. `attack_flag` marks an attack
/// coded with the GSC and `lsf_new` the ISFs at the end of the frame. The reference's `mem`
/// argument is always the encoder's own `LPDmem`, used through `st`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn encod_audio(
    st: &mut EncoderState,
    speech: &[i16],
    speech_at: usize,
    aw: &[i16],
    aq: &[i16],
    t_op: &[i16],
    voicing: &[i16],
    res: &[i16],
    synth: &mut [i16],
    exc: &mut [i16],
    exc_at: usize,
    pitch_buf: &mut [i16],
    voice_factors: &mut [i16],
    bwe_exc: &mut [i16],
    attack_flag: i16,
    coder_type: i16,
    lsf_new: &[i16],
    tmp_noise: &mut i16,
    q_new: i16,
    shift: i16,
) {
    let mut dct_res = [0i16; L_FRAME as usize];
    let mut dct_epit = [0i16; L_FRAME as usize];
    let mut exc_wo_nf = [0i16; L_FRAME as usize];
    let mut m_mean: i16;
    let mut saved_bit_pos: i16 = 0;
    let mut es_pred: i16 = 0;
    let (mut t0_tmp, mut t0_frac_tmp): (i16, i16) = (64, 0);
    let nb_subfr: i16;

    copy(&st.lp_dmem.mem_syn, &mut st.mem_syn_tmp, M);
    st.mem_w0_tmp = st.lp_dmem.mem_w0;

    // Encode GSC attack flag (used to reduce possible pre-echo), the GSC SWB speech flag
    push_indice(st, IND_GSC_ATTACK, attack_flag as u16, 1);
    if sub(coder_type, INACTIVE) != 0 && st.total_brate >= i32::from(ACELP_13K20) {
        push_indice(st, IND_GSC_SWB_SPEECH, st.gsc_noisy_speech as u16, 1);
    }

    // Find and encode the number of subframes
    if st.core_brate >= i32::from(ACELP_9K60) && st.core_brate <= i32::from(ACELP_13K20) {
        for i in 0..5usize {
            if sub(abs_s(st.gsc_lt_diff_etot[MAX_LT as usize - i - 1]), 1536) > 0
                && sub(st.cor_strong_limit, 1) == 0
            {
                st.cor_strong_limit = 0;
            }
        }
    }
    if st.gsc_noisy_speech != 0 {
        nb_subfr = NB_SUBFR;
        st.cor_strong_limit = 0;
    } else {
        let nb_subfr_flag: i16;
        if (st.cor_strong_limit == 0 || sub(coder_type, INACTIVE) == 0)
            && st.core_brate >= i32::from(ACELP_9K60)
        {
            nb_subfr = 2;
            nb_subfr_flag = 0;
            st.cor_strong_limit = 0;
        } else {
            nb_subfr = SWNB_SUBFR;
            nb_subfr_flag = 1;
        }
        if st.core_brate >= i32::from(ACELP_9K60) {
            push_indice(st, IND_HF_NOISE, nb_subfr_flag as u16, 1);
        }
    }

    // Compute adaptive (pitch) excitation contribution
    if st.gsc_noisy_speech != 0 && sub(nb_subfr, NB_SUBFR) == 0 {
        let nb_bits = ES_PRED_BITS_TBL[bit_alloc_idx(st.core_brate, GENERIC, -1, -1) as usize];
        let mut indice = 0i16;
        es_pred_enc(
            &mut es_pred,
            &mut indice,
            L_FRAME,
            res,
            voicing,
            nb_bits,
            0,
            q_new,
        );
        push_indice(st, IND_ES_PRED, indice as u16, nb_bits);
    }

    // `gpit` is the reference's `&st->lt_gpitch_fx`, only read and written by the callee
    let mut gpit = st.lt_gpitch;
    enc_pit_exc(
        st,
        speech,
        speech_at,
        aw,
        aq,
        es_pred,
        t_op,
        voicing,
        res,
        synth,
        exc,
        exc_at,
        &mut t0_tmp,
        &mut t0_frac_tmp,
        pitch_buf,
        nb_subfr,
        &mut gpit,
        &mut saved_bit_pos,
        q_new,
        shift,
    );
    st.lt_gpitch = gpit;

    // DCT transform
    edct_16fx(&exc[exc_at..], &mut dct_epit, L_FRAME, 7);
    edct_16fx(res, &mut dct_res, L_FRAME, 7);

    // Calculate energy dynamics
    let mut l_mean = l_deposit_l(0);
    for i in 7..15usize {
        l_mean = l_mac(l_mean, edyn(&dct_res[i * 16..], 16, q_new), 4096); // Q7
    }
    m_mean = round_word(l_mean); // Q7

    if sub(m_mean, st.mid_dyn) > 0 {
        st.mid_dyn = round_word(l_mac(l_mult(26214, m_mean), 6554, st.mid_dyn));
    // Q7
    } else {
        st.mid_dyn = round_word(l_mac(l_mult(13107, m_mean), 19661, st.mid_dyn));
        // Q7
    }

    if sub(coder_type, INACTIVE) != 0 {
        let index = usquant(
            st.mid_dyn,
            &mut m_mean,
            MIN_DYNAMIC_FX,
            shr(GSF_NF_DELTA_FX, 1),
            GSC_NF_STEPS,
        );
        st.noise_lev = sub(NOISE_LEVEL_SP3 + 1, index);
        st.noise_lev = st.noise_lev.min(NOISE_LEVEL_SP3);
    }
    st.past_dyn_dec = st.noise_lev;

    if st.core_brate <= i32::from(ACELP_8K00) {
        st.noise_lev = st.noise_lev.max(NOISE_LEVEL_SP2);
        push_indice(
            st,
            IND_NOISE_LEVEL,
            sub(st.noise_lev, NOISE_LEVEL_SP2) as u16,
            2,
        );
    } else if st.gsc_noisy_speech != 0 {
        st.noise_lev = NOISE_LEVEL_SP3;
    } else {
        push_indice(
            st,
            IND_NOISE_LEVEL,
            sub(st.noise_lev, NOISE_LEVEL_SP0) as u16,
            3,
        );
    }

    // Find and encode the last band where the adaptive (pitch) contribution is significant
    let mut hangover = st.pit_exc_hangover;
    let mut last_pit_bin = pit_exc_contribution_len(
        st,
        &dct_res,
        &mut dct_epit,
        pitch_buf,
        nb_subfr,
        &mut hangover,
        coder_type,
        q_new,
    );
    st.pit_exc_hangover = hangover;
    if last_pit_bin == 0 {
        st.lp_dmem.tilt_code = 0;
    } else {
        last_pit_bin = add(last_pit_bin, 1);
    }

    // GSC encoder
    let mut tmp_nb_bits_tot = st.nb_bits_tot;
    if st.extl_brate > 0 {
        tmp_nb_bits_tot = sub(tmp_nb_bits_tot, 1);
    }
    if sub(coder_type, INACTIVE) == 0 && st.core_brate <= i32::from(ACELP_9K60) {
        tmp_nb_bits_tot = add(tmp_nb_bits_tot, 5);
    }
    gsc_enc(
        st,
        &mut dct_res,
        &mut dct_epit,
        last_pit_bin,
        tmp_nb_bits_tot,
        nb_subfr,
        coder_type,
        lsf_new,
        &mut exc_wo_nf,
        tmp_noise,
        q_new,
    );

    // iDCT transform
    edct_16fx(&dct_epit, &mut exc[exc_at..], L_FRAME, 7);
    edct_16fx_in_place(&mut exc_wo_nf, L_FRAME, 7);

    // Remove potential pre-echo in case an onset has been detected
    let last_coder_type = st.last_coder_type;
    pre_echo_att(
        &mut st.last_frame_ener,
        &mut exc[exc_at..exc_at + L_FRAME as usize],
        attack_flag,
        q_new,
        last_coder_type,
    );

    // Update BWE excitation
    set16(voice_factors, 0, NB_SUBFR);
    interp_code_5over2(&exc[exc_at..], bwe_exc, L_FRAME);

    // Synthesis
    let mut p_aq = 0usize;
    let mut i_subfr: usize = 0;
    while i_subfr < L_FRAME as usize {
        syn_filt_s(
            1,
            &aq[p_aq..],
            M,
            &exc_wo_nf[i_subfr..],
            &mut synth[i_subfr..],
            L_SUBFR,
            &mut st.lp_dmem.mem_syn,
            1,
        );
        p_aq += M as usize + 1;
        i_subfr += L_SUBFR as usize;
    }

    // Updates
    st.lp_dmem.mem_w0 = st.mem_w0_tmp;
    copy(&exc_wo_nf, &mut exc[exc_at..], L_FRAME);
}

/// `gsc_enc_fx`: the GSC spectrum coder: the difference between the DCT of the residual
/// `res_dct_in` and of the pitch contribution `exc_dct_in` is quantised by band gains and PVQ,
/// and `exc_dct_in` becomes the total excitation (noise filled), `exc_wo_nf` the one without the
/// noise fill. `diff_len` is the bin up to which the pitch contribution is kept, `bits_used` the
/// bits already used by the frame and `lsf_new` the ISFs at the end of the frame.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn gsc_enc(
    st: &mut EncoderState,
    res_dct_in: &mut [i16],
    exc_dct_in: &mut [i16],
    diff_len: i16,
    bits_used: i16,
    nb_subfr: i16,
    coder_type: i16,
    lsf_new: &[i16],
    exc_wo_nf: &mut [i16],
    tmp_noise: &mut i16,
    q_exc: i16,
) {
    let mut exc_diff_q = [0i16; L_FRAME as usize];
    let mut exc_diff = [0i16; L_FRAME as usize];
    let mut bits_per_bands = [0i16; MBANDS_GN as usize];
    let mut concat_in = [0i16; L_FRAME as usize];
    let mut concat_out = [0i16; L_FRAME as usize];
    let mut max_ener_band = [0i16; MBANDS_GN as usize];
    let mut ener_per_bd_i_q = [0i16; MBANDS_GN as usize];
    let mut bitallocation_band = [0i16; MBANDS_GN as usize];
    let mut bitallocation_exc = [0i16; 2];
    let mut inpulses = [0i16; NB_SFM as usize];
    let mut imaxpulse = [0i16; NB_SFM as usize];

    // Initialization
    let mut bit = bits_used;

    // Calculate the difference between the residual spectrum and the spectrum of adaptive
    // excitation (non valuable temporal content present in exc_dct_in is already zeroed)
    vr_subt(res_dct_in, exc_dct_in, &mut exc_diff, L_FRAME);
    exc_diff[0] = 0;

    // Multiply the difference spectrum with the normalized spectral shape of the residual signal
    // This improves the stability of the difference spectrum since the spectral shape of the
    // residual signal is less susceptible to rapid changes than the difference spectrum
    let tmp_band = if diff_len == 0 {
        0
    } else {
        st.mem_last_pit_band
    };
    ener_per_band_comp(&exc_diff, &mut ener_per_bd_i_q, q_exc, MBANDS_GN, 1);

    // Gain quantization; the reference passes the same buffer as input and output
    let gains = ener_per_bd_i_q;
    let (core_brate, bwidth) = (st.core_brate, st.bwidth);
    let mean_gain = gsc_gain_q(
        st,
        &gains,
        &mut ener_per_bd_i_q,
        core_brate,
        coder_type,
        bwidth,
    );
    *tmp_noise = mult_r(320, mean_gain); // 10 in Q5, lp_gainc in Q3

    // Frequency encoder
    let allocation = bands_and_bit_alloc(
        st.cor_strong_limit,
        st.noise_lev,
        core_brate,
        diff_len,
        bit,
        &mut bit,
        &ener_per_bd_i_q,
        &mut max_ener_band,
        &mut bits_per_bands,
        Some((&exc_diff, &mut concat_in)),
        coder_type,
        bwidth,
        st.gsc_noisy_speech,
    );
    let nb_subbands = allocation.nb_subbands;

    let mut q_tmp = q_exc;
    let tmp = pvq_core_enc(
        st,
        &concat_in,
        &mut concat_out,
        &mut q_tmp,
        bit,
        nb_subbands,
        &GSC_SFM_START,
        &GSC_SFM_END,
        &GSC_SFM_SIZE,
        &mut bits_per_bands,
        None,
        &mut inpulses,
        &mut imaxpulse,
        ACELP_CORE,
    );
    scale_sig(
        &mut concat_out,
        GSC_SFM_END[nb_subbands as usize - 1],
        sub(Q_PVQ_OUT, q_tmp),
    );
    bit = sub(bit, tmp);
    while bit > 0 {
        let i = bit.min(16);
        push_indice(st, IND_UNUSED, 0, i);
        bit = sub(bit, i);
    }

    let mut seed_init: i16 = 0;
    let mut last_bin: i16 = 0;
    set16(&mut bitallocation_band, 0, MBANDS_GN);
    for j in 0..nb_subbands as usize {
        let band = max_ener_band[j] as usize;
        exc_diff_q[band * 16..band * 16 + 16].copy_from_slice(&concat_out[j * 16..j * 16 + 16]); // Q12
        last_bin = last_bin.max(max_ener_band[j]);
        bitallocation_band[band] = 1;
        seed_init = add(seed_init, inpulses[j]);
    }

    if sub(st.last_coder_type, AUDIO) != 0 // First audio frame
        && sub(st.last_coder_type, UNVOICED) != 0
    // last_coder_type == INACTIVE is overwritten in update_enc to UNVOICED
    {
        for &value in &concat_out[..shl(nb_subbands, 4) as usize] {
            if value > 0 {
                seed_init = crate::itu::basic_ops::extract_l(l_shl(i32::from(seed_init), 3));
            }
            if value < 0 {
                seed_init = add(seed_init, 3);
            }
        }
        st.seed_tcx = seed_init;
    }

    if st.core_brate == i32::from(ACELP_8K00) && sub(bwidth, NB) != 0 {
        bitallocation_exc = [0, 0];
        if exc_diff_q[L_FRAME8K as usize - 2] != 0 {
            bitallocation_exc[0] = 1;
        }
        if exc_diff_q[L_FRAME8K as usize - 1] != 0 {
            bitallocation_exc[1] = 1;
        }
    }

    // Skip adaptive (pitch) contribution frequency band (no noise added over the adaptive (pitch)
    // contribution). Find x pulses between 1.6-3.2kHz to code in the spectrum of the residual
    // signal. Gain is based on the inter-correlation gain between the pulses found and residual
    // signal
    freq_dnw_scaling(
        st.cor_strong_limit,
        coder_type,
        st.noise_lev,
        core_brate,
        &mut exc_diff_q,
        Q_PVQ_OUT,
    );

    // Estimate noise level. The reference passes NULL for the per-band energy memory, which only
    // the decoder's frame-loss concealment reads.
    let mut lt_ener_per_band = [0i16; MBANDS_GN as usize];
    highband_exc_dct_in(
        core_brate,
        &MFREQ_BINDIV_LOC_FX,
        last_bin,
        diff_len,
        st.noise_lev,
        tmp_band,
        &mut exc_diff_q,
        &mut st.seed_tcx,
        &mut ener_per_bd_i_q,
        nb_subfr,
        exc_dct_in,
        st.last_coder_type,
        &bitallocation_band,
        lsf_new,
        &mut st.last_exc_dct_in,
        &mut st.last_ener,
        &mut st.last_bitallocation_band,
        &bitallocation_exc,
        0,
        coder_type,
        bwidth,
        Some(exc_wo_nf),
        Q_PVQ_OUT,
        q_exc,
        st.gsc_noisy_speech,
        &mut lt_ener_per_band,
    );
    exc_dct_in[0] = 0;
}

/// `edyn_fx`: the dynamics of a vector: the ratio of its maximum to its mean energy (Q7), 10 in
/// Q7 (`1280`) when the mean is zero.
pub fn edyn(vec: &[i16], lvec: i16, qnew: i16) -> i16 {
    let mut ener_mean = l_shl(1, shl(qnew, 1)); // 2*Qnew
    let mut ener_max = l_shl(1, shl(qnew, 1));
    for &value in &vec[..lvec as usize] {
        let l_tmp = l_mult0(value, value); // 2*Qnew
        ener_max = ener_max.max(l_tmp);
        ener_mean = l_add(ener_mean, l_tmp);
    }
    ener_mean = crate::evs::basop::mult_32_16(ener_mean, div_s(1, lvec)); // 2*Qnew

    if ener_mean > 0 {
        let mut exp1 = norm_l(ener_mean);
        let tmp1 = round_word(l_shl(ener_mean, exp1));
        exp1 = sub(30, exp1);

        let mut exp2 = norm_l(ener_max);
        let mut tmp2 = crate::itu::basic_ops::extract_h(l_shl(ener_max, exp2));
        exp2 = sub(30, exp2);

        let scale = shr(sub(tmp1, tmp2), 15);
        tmp2 = shl(tmp2, scale);
        exp2 = sub(exp2, scale);

        let exp3 = sub(exp1, exp2);
        let tmp = div_s(tmp2, tmp1); // Q(15+exp3)
        let l_tmp = l_shr_r(l_mult(tmp, 10), exp3);
        round_word(l_shl(l_tmp, 7)) // Q7
    } else {
        1280
    }
}
