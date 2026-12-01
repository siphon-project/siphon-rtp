//! TS 26.442 `lib_enc/amr_wb_enc_fx.c`: the AMR-WB interoperable (IO) encoder, one frame of 20 ms
//! (`amr_wb_enc_fx`).
//!
//! The reference keeps its frame buffers on the stack of one function; they are in
//! [`AmrWbFrame`] here, split over helpers at the reference's own section boundaries, with the
//! reference's order of operations. Nothing allocates.
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

use crate::evs::basop::mpy_32_16_r;
use crate::evs::cnst::{
    ACELP_23K85, AMR_WB_CORE, BUF_DEC_RATE, DELAY_FIR_RESAMPL_NS, ENC, FRAME_NO_DATA, GAMMA1,
    GENERIC, HQ_CORE, INACTIVE, IND_VAD_FLAG, INT_FS_FX, L_EXC, L_EXC_MEM, L_FFT, L_FRAME,
    L_FRAME16K, L_FRAME32K, L_INP_12K8, L_INP_MEM, L_LOOK_12K8, L_LOOK_16K, L_Q_MEM, L_SUBFR,
    L_SYN_MEM, L_WSP, L_WSP_MEM, M, MAX_FRAME_COUNTER, MIN_ACT_CNG_UPD, MODE2, NB, NB_BANDS,
    NB_SUBFR, NB_SUBFR16K, NUM_ENV_CNG, PREEMPH_FAC, SID_1K75, TILT_FAC_FX, VOIC_BINS, WB,
};
use crate::evs::com::basop_util::basop_util_divide3232_scale;
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::cng_exc::cng_exc;
use crate::evs::com::deemph::e_util_deemph2;
use crate::evs::com::hp50::hp20;
use crate::evs::com::lsf_tools::{e_lpc_isp_isf_conversion, lsp2isp, lsp2lsf};
use crate::evs::com::lsp_conv_poly::lsp_convert_poly;
use crate::evs::com::modif_fs::modify_fs;
use crate::evs::com::residu::calc_residu;
use crate::evs::com::syn_12k8::syn_12k8;
use crate::evs::com::syn_filt::synth_mem_updt2;
use crate::evs::com::tools::{copy, copy32, copy_scale_sig, mean32, scale_sig, set16};
use crate::evs::enc::analy_lp::analy_lp_amr_wb;
use crate::evs::enc::analy_sp::analy_sp;
use crate::evs::enc::bw_detect::bw_detect;
use crate::evs::enc::cng_enc::{cng_enc, CngLsfQuantiser};
use crate::evs::enc::cor_shif::correlation_shift;
use crate::evs::enc::core_enc_updt::core_encode_update;
use crate::evs::enc::core_switching_enc::core_switching_pre_enc;
use crate::evs::enc::dtx::dtx;
use crate::evs::enc::enc_amr_wb::encod_amr_wb;
use crate::evs::enc::find_wsp::find_wsp;
use crate::evs::enc::hf_cod_amrwb::hf_cod_init;
use crate::evs::enc::isf_enc_amr_wb::isf_enc_amr_wb;
use crate::evs::enc::long_enr::long_enr;
use crate::evs::enc::nois_est::{noise_est, noise_est_down, noise_est_pre};
use crate::evs::enc::pitch_ol::{pitch_ol, pitch_ol_init};
use crate::evs::enc::rst_enc::cng_reset_enc;
use crate::evs::enc::scale_enc::{preemph_scaled, scale_mem_enc, scale_mem_pre_proc, scale_wsp};
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::updt_enc::{updt_enc, updt_io_switch_enc};
use crate::evs::enc::vad::{dtx_hangover_addition, wb_vad};
use crate::evs::enc::vad_param_updt::vad_param_updt;
use crate::evs::macros::ns2sa_fx2;
use crate::evs::rom::{GEWB_AVE_FX, STABLE_ISP_FX};
use crate::itu::basic_ops::{add, l_add, l_deposit_h, l_shr, l_shr_r, mult_r, sub};

const ORDER: usize = M as usize;
const FRAME: usize = L_FRAME as usize;
const SUBFRAME: usize = L_SUBFR as usize;
const INP_MEM: usize = L_INP_MEM as usize;
const WSP_MEM: usize = L_WSP_MEM as usize;
const EXC_MEM: usize = L_EXC_MEM as usize;

/// Offset of the current frame's 12.8 kHz input in `old_inp` (`inp = new_inp - L_LOOK_12k8`).
const INP_AT: usize = INP_MEM - L_LOOK_12K8 as usize;
/// Offset of the current frame's 16 kHz input in `old_inp_16k` (`inp_16k = new_inp_16k - L_LOOK_16k`).
const INP_16K_AT: usize = INP_MEM - L_LOOK_16K as usize;

/// The LSF quantisers `CNG_enc_fx` calls: in AMR-WB IO mode the ISF quantiser of the encoder.
/// The primary-mode quantiser (`lsf_enc_fx`) is not reachable from this encoder: `CNG_enc_fx`
/// only asks for it when `Opt_AMR_WB` is off, and the AMR-WB IO encoder runs with it on.
struct AmrWbIoQuantiser;

impl CngLsfQuantiser for AmrWbIoQuantiser {
    fn isf_enc_amr_wb(&mut self, st: &mut EncoderState, lsf_new: &mut [i16], lsp_new: &mut [i16]) {
        // isf_enc_amr_wb_fx(st, lsf_new, lsp_new, NULL, NULL): the SID path of the quantiser
        // leaves `aq` and `stab_fac` untouched
        let mut aq = [0i16; NB_SUBFR as usize * (M as usize + 1)];
        let mut stab_fac = st.stab_fac;
        isf_enc_amr_wb(st, lsf_new, lsp_new, &mut aq, &mut stab_fac);
    }

    fn lsf_enc(
        &mut self,
        _st: &mut EncoderState,
        _l_frame: i16,
        _lsf_new: &mut [i16],
        _lsp_new: &mut [i16],
        _q_new: i16,
    ) {
        // Never reached: `cng_enc` asks for this quantiser only when `opt_amr_wb` is off. The
        // primary-mode quantiser (`lsf_enc_fx`) is ported with the primary-mode encoder.
    }
}

/// The frame buffers and scalars of `amr_wb_enc_fx`.
struct AmrWbFrame {
    /// `old_inp`: old input signal at 12.8 kHz, then the frame.
    old_inp: [i16; L_INP_12K8 as usize],
    /// `old_inp_16k`: old input signal at 16 kHz, then the frame.
    old_inp_16k: [i16; L_INP_12K8 as usize + SUBFRAME],
    /// `old_exc`: excitation history, then the frame.
    old_exc: [i16; L_EXC as usize],
    /// `old_wsp`: weighted signal history, then the frame.
    old_wsp: [i16; L_WSP as usize],
    fr_bands: [i32; 2 * NB_BANDS as usize],
    lf_e: [i32; 2 * VOIC_BINS as usize],
    tmp_n: [i32; NB_BANDS as usize],
    tmp_e: [i32; NB_BANDS as usize],
    ps: [i32; L_FFT as usize / 2],
    fft_buff: [i16; 2 * L_FFT as usize],
    a: [i16; NB_SUBFR as usize * (M as usize + 1)],
    aw: [i16; NB_SUBFR as usize * (M as usize + 1)],
    aq: [i16; NB_SUBFR as usize * (M as usize + 1)],
    eps_p_h: [i16; ORDER + 1],
    eps_p_l: [i16; ORDER + 1],
    isp_new: [i16; ORDER],
    isf_new: [i16; ORDER],
    syn: [i16; FRAME],
    res: [i16; FRAME],
    exc2: [i16; FRAME],
    exc3: [i16; FRAME],
    pitch_buf: [i16; NB_SUBFR as usize],
    hf_gain: [i16; NB_SUBFR as usize],
    dummy_buf: [i16; L_FRAME32K as usize],
    q_env: [i32; NUM_ENV_CNG as usize],
    pitch: [i16; 3],
    voicing: [i16; 3],
    q_r: [i16; 2],
    scale_fac: [i16; 2],
    ener: i32,
    le_min_scaled: i32,
    etot: i16,
    rel_e: i16,
    corr_shift: i16,
    vad_flag: i16,
    local_vad: i16,
    vad_flag_dtx: i16,
    vad_hover_flag: i16,
    local_vad_he_sad: i16,
    coder_type: i16,
    q_new: i16,
    shift: i16,
    /// `Q_exp`: the differential scaling of the frame, which `Scale_wsp` extends.
    q_exp: i16,
    allow_cn_step: i16,
    sid_bw: i16,
}

impl AmrWbFrame {
    fn new() -> Self {
        Self {
            old_inp: [0; L_INP_12K8 as usize],
            old_inp_16k: [0; L_INP_12K8 as usize + SUBFRAME],
            old_exc: [0; L_EXC as usize],
            old_wsp: [0; L_WSP as usize],
            fr_bands: [0; 2 * NB_BANDS as usize],
            lf_e: [0; 2 * VOIC_BINS as usize],
            tmp_n: [0; NB_BANDS as usize],
            tmp_e: [0; NB_BANDS as usize],
            ps: [0; L_FFT as usize / 2],
            fft_buff: [0; 2 * L_FFT as usize],
            a: [0; NB_SUBFR as usize * (M as usize + 1)],
            aw: [0; NB_SUBFR as usize * (M as usize + 1)],
            aq: [0; NB_SUBFR as usize * (M as usize + 1)],
            eps_p_h: [0; ORDER + 1],
            eps_p_l: [0; ORDER + 1],
            isp_new: [0; ORDER],
            isf_new: [0; ORDER],
            syn: [0; FRAME],
            res: [0; FRAME],
            exc2: [0; FRAME],
            exc3: [0; FRAME],
            pitch_buf: [0; NB_SUBFR as usize],
            hf_gain: [0; NB_SUBFR as usize],
            dummy_buf: [0; L_FRAME32K as usize],
            q_env: [0; NUM_ENV_CNG as usize],
            pitch: [0; 3],
            voicing: [0; 3],
            q_r: [0; 2],
            scale_fac: [0; 2],
            ener: 0,
            le_min_scaled: 0,
            etot: 0,
            rel_e: 0,
            corr_shift: 0,
            vad_flag: 0,
            local_vad: 0,
            vad_flag_dtx: 0,
            vad_hover_flag: 0,
            local_vad_he_sad: 0,
            coder_type: GENERIC,
            q_new: 0,
            shift: 0,
            q_exp: 0,
            allow_cn_step: 0,
            sid_bw: 0,
        }
    }
}

/// `amr_wb_enc_fx`: encode one frame of AMR-WB IO mode. `input_sp[..n_samples]` is the input
/// frame at the input sampling rate (the rest of the frame is zero filled); the frame's indices
/// are left in the state's list for the bitstream writer.
pub fn amr_wb_enc(st: &mut EncoderState, input_sp: &[i16], n_samples: i16) {
    let mut f = AmrWbFrame::new();

    amr_wb_enc_start(st, &mut f, input_sp, n_samples);
    amr_wb_enc_analysis(st, &mut f);

    if st.core_brate == i32::from(SID_1K75) || st.core_brate == i32::from(FRAME_NO_DATA) {
        amr_wb_enc_sid_frame(st, &mut f);
    } else {
        amr_wb_enc_active_frame(st, &mut f);
    }

    amr_wb_enc_finish(st, &mut f);
}

/// `amr_wb_enc_fx` from its start to the scaling of the memories: initialisation, buffering and
/// high-pass filtering of the input, sampling-rate switching of the memories, resampling to
/// 12.8 kHz and pre-emphasis.
fn amr_wb_enc_start(st: &mut EncoderState, f: &mut AmrWbFrame, input_sp: &[i16], n_samples: i16) {
    // Initialization
    st.l_frame = L_FRAME;
    st.gamma = GAMMA1;
    st.core = AMR_WB_CORE;
    st.core_brate = st.total_brate;
    st.input_bwidth = st.last_input_bwidth;
    st.bwidth = st.last_bwidth;
    f.coder_type = GENERIC;
    let input_frame = st.input_frame;
    st.extl = -1;
    st.encoder_past_samples_enc = (L_FRAME * 9) / 16;
    st.encoder_lookahead_enc = L_LOOK_12K8;
    st.bpf_off = 0;
    if st.last_core == HQ_CORE || st.last_codec_mode == MODE2 {
        st.bpf_off = 1;
    }
    st.igf = 0;

    // Updates in case of EVS primary mode -> AMR-WB IO mode switching
    if st.last_core != AMR_WB_CORE {
        updt_io_switch_enc(st, input_frame);
    }

    // Updates in case of HQ -> AMR-WB IO mode switching
    f.q_new = 0;
    core_switching_pre_enc(st, None, None);

    set16(&mut f.hf_gain, 0, NB_SUBFR);
    set16(&mut f.old_inp, 0, L_INP_12K8);

    copy(&st.lp_dmem.old_exc, &mut f.old_exc, L_EXC_MEM);
    copy(&st.old_inp_12k8, &mut f.old_inp, L_INP_MEM);
    copy(&st.old_wsp, &mut f.old_wsp, L_WSP_MEM);
    copy(&st.old_inp_16k, &mut f.old_inp_16k, L_INP_MEM);

    // in case of switching, reset AMR-WB BWE memories
    if st.total_brate == i32::from(ACELP_23K85) && st.last_core_brate != i32::from(ACELP_23K85) {
        hf_cod_init(
            &mut st.mem_hp400_enc,
            &mut st.mem_hf_enc,
            &mut st.mem_syn_hf_enc,
            &mut st.mem_hf2_enc,
            &mut st.gain_alpha,
        );
    }

    // set input samples buffer: get delay to synchronize ACELP and MDCT frame
    let delay = ns2sa_fx2(st.input_fs, DELAY_FIR_RESAMPL_NS);
    let source = st.input - delay as usize;
    st.input_buff.copy_within(
        source..source + (input_frame + delay) as usize,
        st.old_input_signal,
    );

    // Buffering of input signal, HP filtering
    let input_at = st.input;
    let n_samples = n_samples as usize;
    st.input_buff[input_at..input_at + n_samples].copy_from_slice(&input_sp[..n_samples]);
    st.input_buff[input_at + n_samples..input_at + input_frame as usize].fill(0);
    hp20(
        &mut st.input_buff[input_at..],
        1,
        input_frame,
        &mut st.mem_hp20_in,
        st.input_fs,
    );

    // switching from ACELP@16k core to AMR-WB IO mode
    st.rate_switching_reset = 0;
    if st.last_core != AMR_WB_CORE && st.last_l_frame == L_FRAME16K && st.last_core != HQ_CORE {
        // in case of switching, do not apply BPF
        st.bpf_off = 1;
        st.rate_switching_reset = lsp_convert_poly(&mut st.lsp_old, L_FRAME, 1);

        // convert old quantized LSF vector
        lsp2lsf(&st.lsp_old, &mut st.lsf_old, M, i32::from(INT_FS_FX));

        // Reset LPC mem
        copy(&GEWB_AVE_FX, &mut st.mem_ar, M);
        set16(&mut st.mem_ma, 0, M);

        // update synthesis filter memories
        synth_mem_updt2(
            L_FRAME,
            st.last_l_frame,
            &mut st.lp_dmem.old_exc,
            &mut st.lp_dmem.mem_syn_r,
            &mut st.mem_syn1,
            Some(&mut st.lp_dmem.mem_syn),
            ENC,
        );
        copy(&st.lp_dmem.old_exc, &mut f.old_exc, L_EXC_MEM);
        st.lp_dmem.mem_syn2 = st.mem_syn1;
        st.lp_dmem.mem_syn3 = st.lp_dmem.mem_syn2;

        // lsp -> isp
        let mut isp_tmp = [0i16; ORDER];
        copy(&STABLE_ISP_FX, &mut isp_tmp, M);
        let lsp_old = st.lsp_old;
        lsp2isp(&lsp_old, &mut st.lsp_old, &mut isp_tmp, M);
    }

    // update buffer of old subframe pitch values
    if st.last_l_frame != L_FRAME {
        let tmp = if st.last_l_frame == L_FRAME32K {
            13107 // (float)12800/(float)32000
        } else if st.last_l_frame == 512 {
            16384 // (float)12800/(float)25600
        } else {
            26214 // (float)12800/(float)16000, st->last_L_frame == L_FRAME16k
        };

        for i in (NB_SUBFR16K - NB_SUBFR) as usize..NB_SUBFR16K as usize {
            st.old_pitch_buf[i - 1] = mult_r(tmp, st.old_pitch_buf[i]);
        }
        for i in (2 * NB_SUBFR16K - NB_SUBFR) as usize..(2 * NB_SUBFR16K) as usize {
            st.old_pitch_buf[i - 2] = mult_r(tmp, st.old_pitch_buf[i]);
        }
    }

    if st.last_bwidth == NB && st.ini_frame != 0 {
        st.rate_switching_reset = 1;
    }

    // Change the sampling frequency to 12.8 kHz
    modify_fs(
        &st.input_buff[input_at..],
        input_frame,
        st.input_fs,
        &mut f.old_inp[INP_MEM..],
        12800,
        &mut st.mem_decim,
        0,
    );

    // update signal buffer
    copy(
        &f.old_inp[INP_MEM..],
        &mut st.buf_speech_enc[FRAME..],
        L_FRAME,
    );
    scale_sig(&mut st.buf_speech_enc[FRAME..], L_FRAME, 1);

    // Perform fixed preemphasis through 1 - g*z^-1
    preemph_scaled(
        &mut f.old_inp[INP_MEM..],
        &mut f.q_new,
        &mut st.mem_preemph,
        &mut st.q_max,
        PREEMPH_FAC,
        0,
        1,
        L_Q_MEM,
        L_FRAME,
        st.last_coder_type,
        1,
    );

    let mut q_exp = sub(f.q_new, st.q_old);
    st.q_old = f.q_new;

    f.le_min_scaled = scale_mem_pre_proc(
        st.ini_frame,
        q_exp,
        &mut f.q_new,
        Some(&mut f.old_inp),
        &mut st.mem_wsp,
        &mut st.enr_o,
        &mut st.bckr,
        &mut st.ave_enr,
        &mut st.ave_enr2,
        &mut st.fr_bands1,
        &mut st.fr_bands2,
        &mut st.bin_e_old,
    );

    f.q_exp = sub(f.q_new, st.prev_q_new);
    scale_mem_enc(
        f.q_exp,
        &mut f.old_inp_16k,
        &mut f.old_exc,
        &mut st.old_bwe_exc,
        &mut st.lp_dmem.mem_w0,
        &mut st.lp_dmem.mem_syn,
        &mut st.lp_dmem.mem_syn2,
        &mut st.mem_deemp_pre_q,
        &mut st.last_exc_dct_in,
        &mut st.old_input_lp,
    );
}

/// The signal analysis of `amr_wb_enc_fx`: spectrum and band energies, VAD, DTX decision, noise
/// estimation, bandwidth detection, LP analysis, weighted speech, open-loop pitch and the
/// resampling of the input to 16 kHz.
fn amr_wb_enc_analysis(st: &mut EncoderState, f: &mut AmrWbFrame) {
    let q_new = f.q_new;
    let input_frame = st.input_frame;
    let mut noisy_speech_ho = 0i16;
    let mut clean_speech_ho = 0i16;
    let mut nb_speech_ho = 0i16;
    let mut snr_sum_he = 0i16;

    // Compute spectrum, find energy per critical frequency band
    // Track energy and signal dynamics
    // Detect NB spectrum in a 16kHz-sampled input
    analy_sp(
        &f.old_inp,
        INP_AT,
        q_new,
        &mut f.fr_bands,
        &mut f.lf_e,
        &mut f.etot,
        st.min_band,
        st.max_band,
        f.le_min_scaled,
        &mut f.scale_fac,
        &mut st.bin_e,
        &mut st.bin_e_old,
        Some(&mut f.ps),
        &mut st.lg_bin_e,
        &mut st.band_energies,
        &mut f.fft_buff,
    );

    noise_est_pre(
        f.etot,
        st.ini_frame,
        &mut st.etot_l,
        &mut st.etot_h,
        &mut st.etot_l_lp,
        &mut st.etot_last,
        &mut st.etot_v_h2,
        &mut st.sign_dyn_lp,
        st.harm_cor_cnt,
        &mut st.etot_lp,
    );

    // VAD
    f.vad_flag = wb_vad(
        st,
        &f.fr_bands,
        &mut f.local_vad,
        &mut noisy_speech_ho,
        &mut clean_speech_ho,
        &mut nb_speech_ho,
        &mut snr_sum_he,
        &mut f.local_vad_he_sad,
        q_new,
    );

    if f.vad_flag == 0 {
        f.coder_type = INACTIVE;
    }

    // apply DTX hangover for CNG analysis
    f.vad_flag_dtx = dtx_hangover_addition(
        st,
        f.local_vad,
        f.vad_flag,
        sub(st.lp_speech, st.lp_noise),
        0,
        &mut f.vad_hover_flag,
    );

    // Select SID or FRAME_NO_DATA frame if DTX enabled
    if st.last_core != AMR_WB_CORE {
        st.fd_cng_reset_flag = 1;
    } else if st.fd_cng_reset_flag > 0 && st.fd_cng_reset_flag < 10 {
        st.fd_cng_reset_flag = add(st.fd_cng_reset_flag, 1);
    } else {
        st.fd_cng_reset_flag = 0;
    }

    dtx(st, f.vad_flag_dtx, &f.old_inp[INP_AT..], q_new);

    // Noise energy down-ward update and total noise energy estimation
    // Long-term energies and relative frame energy updates
    // Correlation correction as a function of total noise level
    let etot_last = st.etot_last;
    noise_est_down(
        &f.fr_bands,
        &mut st.bckr,
        &mut f.tmp_n,
        &mut f.tmp_e,
        st.min_band,
        st.max_band,
        &mut st.total_noise,
        f.etot,
        etot_last,
        &mut st.etot_v_h2,
        q_new,
        f.le_min_scaled,
    );

    let high_lpn_flag = 0;
    long_enr(st, f.etot, f.local_vad_he_sad, high_lpn_flag);
    f.rel_e = sub(f.etot, st.lp_speech); // Q8

    let lp_bckr = if sub(st.bwidth, NB) != 0 {
        mean32(&st.bckr, 10)
    } else {
        mean32(&st.bckr[1..], 9)
    };
    let mut hp_bckr = l_shr(
        l_add(
            st.bckr[(st.max_band - 1) as usize],
            st.bckr[st.max_band as usize],
        ),
        1,
    );
    if hp_bckr == 0 {
        // Avoid division by zero.
        hp_bckr = 1;
    }
    let mut e_tmp = 0i16;
    let tmp = basop_util_divide3232_scale(lp_bckr, hp_bckr, &mut e_tmp);
    let ltmp = l_shr_r(l_deposit_h(tmp), sub(15, e_tmp));
    st.bckr_tilt_lt = l_add(mpy_32_16_r(st.bckr_tilt_lt, 29491), mpy_32_16_r(ltmp, 3277));

    f.corr_shift = correlation_shift(st.total_noise);

    // WB, SWB and FB bandwidth detector
    bw_detect(st, st.input, f.local_vad, None);

    // in AMR_WB IO, limit the maximum band-width to WB
    if sub(st.bwidth, WB) > 0 {
        st.bwidth = WB;
    }

    // Perform LP analysis
    // Compute weighted inp
    // Perform open-loop pitch analysis
    // Perform 1/4 pitch precision improvement
    if f.vad_flag == 0 {
        // reset the OL pitch tracker memories during inactive frames
        pitch_ol_init(
            &mut st.old_thres,
            &mut st.old_pitch,
            &mut st.delta_pit,
            &mut st.old_corr,
        );
    }

    analy_lp_amr_wb(
        &f.old_inp,
        INP_AT,
        &mut f.ener,
        &mut f.a,
        &mut f.eps_p_h,
        &mut f.eps_p_l,
        &mut f.isp_new,
        &mut st.lsp_old1,
        &mut f.isf_new,
        st.old_pitch_la,
        st.old_voicing_la,
        q_new,
        &mut f.q_r,
    );

    find_wsp(
        &f.a,
        &f.old_inp,
        INP_AT,
        &mut f.old_wsp[WSP_MEM..],
        &mut st.mem_wsp,
        TILT_FAC_FX,
        L_FRAME,
        L_LOOK_12K8,
        L_SUBFR,
        &mut f.aw,
        GAMMA1,
        NB_SUBFR,
    );
    scale_wsp(
        &mut f.old_wsp,
        WSP_MEM,
        &mut st.old_wsp_max,
        &mut f.shift,
        &mut f.q_exp,
        &mut st.old_wsp_shift,
        &mut st.old_wsp2,
        &mut st.mem_decim2,
        &mut st.old_wsp,
        add(L_FRAME, L_LOOK_12K8),
    );

    let mut excitation_max_test: i16 = -32768;
    for &value in &f.old_exc[..EXC_MEM] {
        excitation_max_test = excitation_max_test.max(crate::itu::basic_ops::abs_s(value));
    }

    if sub(excitation_max_test, 8192) > 0 && f.shift == 0 {
        f.shift = -1;
    }
    pitch_ol(
        &mut f.pitch,
        &mut f.voicing,
        &mut st.old_pitch,
        &mut st.old_corr,
        f.corr_shift,
        &mut st.old_thres,
        &mut st.delta_pit,
        &mut st.old_wsp2,
        &f.old_wsp[WSP_MEM..],
        &mut st.mem_decim2,
        f.rel_e,
        0,
        st.bwidth,
        st.opt_sc_vbr,
    );
    st.old_pitch_la = f.pitch[2];
    st.old_voicing_la = f.voicing[2];

    // VAD parameters update
    vad_param_updt(st, &f.pitch, &f.voicing, st.pit_o, f.corr_shift, &f.a);

    // Update estimated noise energy and voicing cut-off frequency
    let mut cor_map_sum = 0i16;
    let mut sp_div = 0i16;
    let mut q_sp_div = 0i16;
    let mut non_sta_x = 0i16;
    let mut harm_flag = 0i16;
    let mut sp_floor = 0i16;
    noise_est(
        st,
        &f.tmp_n,
        &f.pitch,
        &f.voicing,
        &f.eps_p_h,
        &f.eps_p_l,
        f.etot,
        f.rel_e,
        f.corr_shift,
        &f.tmp_e,
        &f.fr_bands,
        &mut cor_map_sum,
        &mut sp_div,
        &mut q_sp_div,
        &mut non_sta_x,
        &mut harm_flag,
        &f.lf_e,
        q_new,
        f.le_min_scaled,
        &mut sp_floor,
    );

    // Change the sampling frequency to 16 kHz, input@16kHz needed for AMR-WB IO BWE @23.85kbps
    let input_at = st.input;
    if st.input_fs == 16000 {
        // no resampling needed, only delay adjustement to account for the FIR resampling delay
        let tmps = ns2sa_fx2(16000, DELAY_FIR_RESAMPL_NS);
        copy_scale_sig(
            &st.mem_decim16k[tmps as usize..],
            &mut f.old_inp_16k[INP_MEM..],
            tmps,
            -1,
        ); // Input in Q0 -> Output in Q-1 to mimic the resampling filter
        copy_scale_sig(
            &st.input_buff[input_at..],
            &mut f.old_inp_16k[INP_MEM + tmps as usize..],
            sub(input_frame, tmps),
            -1,
        );
        let from = input_at + (input_frame - 2 * tmps) as usize;
        copy(&st.input_buff[from..], &mut st.mem_decim16k, tmps * 2); // memory still in Q0
    } else if st.input_fs == 32000 || st.input_fs == 48000 {
        modify_fs(
            &st.input_buff[input_at..],
            input_frame,
            st.input_fs,
            &mut f.old_inp_16k[INP_MEM..],
            16000,
            &mut st.mem_decim16k,
            0,
        );
    }
}

/// Encoding of SID frames and `FRAME_NO_DATA` frames in `amr_wb_enc_fx`: the CNG parameters, the
/// comfort noise excitation and its synthesis, and the resets of the active-speech coder.
fn amr_wb_enc_sid_frame(st: &mut EncoderState, f: &mut AmrWbFrame) {
    let q_new = f.q_new;

    // encode CNG parameters
    let burst_ho_cnt = st.burst_ho_cnt;
    let ener = f.ener;
    cng_enc(
        st,
        &mut AmrWbIoQuantiser,
        L_FRAME,
        &mut f.aq,
        &f.old_inp,
        INP_AT,
        ener,
        &mut f.isp_new,
        &mut f.isf_new,
        &mut f.allow_cn_step,
        burst_ho_cnt,
        sub(q_new, 1),
        &mut f.q_env,
        &mut f.sid_bw,
    );

    // comfort noise generation
    cng_exc(
        st.core_brate,
        L_FRAME,
        &mut st.enew,
        &mut st.cng_seed,
        &mut f.old_exc,
        EXC_MEM,
        &mut f.exc2,
        &mut st.lp_ener,
        st.last_core_brate,
        st.first_cng,
        &mut st.cng_ener_seed,
        &mut f.dummy_buf,
        f.allow_cn_step,
        &mut st.last_allow_cn_step,
        sub(st.prev_q_new, 1),
        sub(q_new, 1),
        st.num_ho,
        &f.q_env,
        &mut st.lp_env,
        &mut st.old_env,
        &mut st.exc_mem,
        &mut st.exc_mem1,
        f.sid_bw,
        &mut st.cng_ener_seed1,
        &mut f.exc3,
        st.opt_amr_wb,
    );

    if st.first_cng == 0 {
        st.first_cng = 1;
    }

    // synthesis
    let q_syn = st.q_syn;
    syn_12k8(
        L_FRAME,
        &f.aq,
        &f.exc2,
        &mut f.dummy_buf,
        &mut st.lp_dmem.mem_syn3,
        1,
        q_new,
        q_syn,
    );

    // reset the encoder
    let (synthesis, voice_factors) = f.dummy_buf.split_at_mut(FRAME);
    cng_reset_enc(st, &mut f.pitch_buf, voice_factors, 0);

    // update st->mem_syn1 for ACELP core switching
    st.mem_syn1 = st.lp_dmem.mem_syn3;

    // update ACELP core synthesis filter memory
    st.lp_dmem.mem_syn = st.lp_dmem.mem_syn3;

    // update old synthesis buffer - needed for ACELP internal sampling rate switching
    copy(
        &synthesis[FRAME - L_SYN_MEM as usize..],
        &mut st.lp_dmem.mem_syn_r,
        L_SYN_MEM,
    );
    // Update MODE2 core switching memory
    e_util_deemph2(
        sub(q_new, 1),
        synthesis,
        PREEMPH_FAC,
        L_FRAME,
        &mut st.lp_dmem.syn[ORDER],
    );
    copy(&synthesis[FRAME - ORDER - 1..], &mut st.lp_dmem.syn, M + 1);
}

/// Encoding of all other frames in `amr_wb_enc_fx`: ISF quantisation, the residual, the excitation
/// and the memory updates for core switching.
fn amr_wb_enc_active_frame(st: &mut EncoderState, f: &mut AmrWbFrame) {
    let q_new = f.q_new;

    // After inactive period, use the most up-to-date ISPs
    if st.last_core_brate == i32::from(FRAME_NO_DATA) || st.last_core_brate == i32::from(SID_1K75) {
        st.lsp_old = st.lsp_cng;
        e_lpc_isp_isf_conversion(&st.lsp_cng, &mut st.lsf_old, M);
        set16(&mut f.old_exc, 0, L_EXC_MEM);
    }

    // ISF Quantization and interpolation
    let mut stab_fac = st.stab_fac;
    isf_enc_amr_wb(st, &mut f.isf_new, &mut f.isp_new, &mut f.aq, &mut stab_fac);
    st.stab_fac = stab_fac;

    // Calculation of LP residual (filtering through A[z] filter)
    calc_residu(
        &f.old_inp,
        INP_AT,
        &mut f.res,
        &f.aq,
        st.l_frame,
        st.opt_dtx_on,
        &mut st.burst_ho_cnt,
        st.bwidth,
        st.cng_mode,
        0,
        0,
    );
    st.burst_ho_cnt = 0;

    // Encode excitation
    encod_amr_wb(
        st,
        &f.old_inp,
        INP_AT,
        &f.aw,
        &f.aq,
        &f.pitch,
        &f.voicing,
        &f.res,
        &mut f.syn,
        &mut f.old_exc,
        EXC_MEM,
        &mut f.exc2,
        &mut f.pitch_buf,
        &mut f.hf_gain,
        &f.old_inp_16k[INP_16K_AT..],
        f.shift,
        q_new,
    );

    // update st->mem_syn1 for ACELP core switching
    st.mem_syn1 = st.lp_dmem.mem_syn;

    // update old synthesis buffer - needed for ACELP internal sampling rate switching
    copy(
        &f.syn[FRAME - L_SYN_MEM as usize..],
        &mut st.lp_dmem.mem_syn_r,
        L_SYN_MEM,
    );

    // Update MODE2 core switching memory
    e_util_deemph2(
        sub(q_new, 1),
        &mut f.syn,
        PREEMPH_FAC,
        L_FRAME,
        &mut st.lp_dmem.syn[ORDER],
    );
    copy(&f.syn[FRAME - ORDER - 1..], &mut st.lp_dmem.syn, M + 1);

    // Write VAD information into the bitstream in AMR-WB IO mode
    push_indice(st, IND_VAD_FLAG, f.vad_flag as u16, 1);
}

/// The updates at the end of `amr_wb_enc_fx`: the old-signal buffers, the common updates, the core
/// update and the main codec parameters of the next frame.
fn amr_wb_enc_finish(st: &mut EncoderState, f: &mut AmrWbFrame) {
    let q_new = f.q_new;

    // update old weighted speech buffer - for OL pitch analysis
    copy(&f.old_wsp[FRAME..], &mut st.old_wsp, L_WSP_MEM);

    // update old input signal buffer
    copy(&f.old_inp[FRAME..], &mut st.old_inp_12k8, L_INP_MEM);

    // update old input signal @16kHz buffer
    if st.input_fs > 8000 {
        copy(
            &f.old_inp_16k[L_FRAME16K as usize..],
            &mut st.old_inp_16k,
            L_INP_MEM,
        );
    }

    // update of old per-band energy spectrum
    copy32(&f.fr_bands[NB_BANDS as usize..], &mut st.enr_o, NB_BANDS);

    // update the last bandwidth
    st.last_input_bwidth = st.input_bwidth;
    st.last_bwidth = st.bwidth;

    // update signal buffers
    copy(
        &f.old_inp[INP_MEM..],
        &mut st.buf_speech_enc_pe[FRAME..],
        L_FRAME,
    );
    copy(
        &f.old_wsp[WSP_MEM..],
        &mut st.buf_wspeech_enc[FRAME + SUBFRAME..],
        L_FRAME + L_LOOK_12K8,
    );
    updt_enc(
        st,
        L_FRAME,
        f.coder_type,
        &f.old_exc,
        &f.pitch_buf,
        0,
        &f.aq,
        &f.isf_new,
        &f.isp_new,
        &f.dummy_buf,
    );

    core_encode_update(st);

    // update main codec parameters
    st.last_extl = -1;
    st.last_core = st.core;
    st.last_l_frame = L_FRAME;
    st.last_core_brate = st.core_brate;
    st.last_total_brate = st.total_brate;
    st.etot_last = f.etot;
    st.last_coder_type_raw = st.coder_type_raw;
    st.last_codec_mode = st.codec_mode;

    st.prev_q_new = q_new;

    // Increase the counter of initialization frames
    if sub(st.ini_frame, MAX_FRAME_COUNTER) < 0 {
        st.ini_frame = add(st.ini_frame, 1);
    }

    if st.core_brate > i32::from(SID_1K75) {
        st.last_active_brate = st.total_brate;
    }

    if st.core_brate > i32::from(SID_1K75) && st.first_cng != 0 {
        if sub(st.act_cnt, BUF_DEC_RATE) >= 0 {
            st.act_cnt = 0;
        }

        st.act_cnt = add(st.act_cnt, 1);

        if sub(st.act_cnt, BUF_DEC_RATE) == 0 && st.ho_hist_size > 0 {
            st.ho_hist_size = sub(st.ho_hist_size, 1);
        }

        st.act_cnt2 = add(st.act_cnt2, 1);
        if sub(st.act_cnt2, MIN_ACT_CNG_UPD) >= 0 {
            st.act_cnt2 = MIN_ACT_CNG_UPD;
        }
    }
}

#[cfg(test)]
mod tests {
    // `amr_wb_enc` is proven against the reference on the whole encoder state at the end of every
    // frame (`tests/evs_fn_oracle/enc_amr_wb_lockstep.rs`) and on the bitstream of all 477 AMR-WB
    // IO sequences (`tests/evs_enc_conformance.rs`).
    use super::*;
    use crate::evs::enc::init_enc::init_encoder;

    fn encoder(total_brate: i32) -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.input_fs = 16000;
        st.input_frame = 320;
        st.total_brate = total_brate;
        st.opt_amr_wb = 1;
        st.max_bwidth = WB;
        st.codec_mode = MODE2;
        let _ = init_encoder(&mut st);
        st
    }

    #[test]
    fn a_silent_frame_codes_the_bits_of_its_rate_and_updates_the_frame_memories() {
        for (rate, bits) in [(6600, 132), (12650, 253), (23850, 477)] {
            let mut st = encoder(rate);
            amr_wb_enc(&mut st, &[0i16; 320], 320);
            assert_eq!(st.nb_bits_tot, bits, "{rate}");
            assert_eq!(st.last_core, AMR_WB_CORE);
            assert_eq!(st.last_core_brate, rate);
            assert_eq!(st.ini_frame, 1);
            assert_eq!(st.last_l_frame, L_FRAME);
        }
    }

    #[test]
    fn a_short_last_frame_is_padded_with_zeros() {
        let mut st = encoder(6600);
        amr_wb_enc(&mut st, &[100i16; 320], 320);
        let mut st_short = encoder(6600);
        let mut padded = [0i16; 320];
        padded[..100].fill(100);
        amr_wb_enc(&mut st_short, &padded, 100);
        let mut st_full = encoder(6600);
        amr_wb_enc(&mut st_full, &padded, 320);
        assert_eq!(st_short.input_buff, st_full.input_buff);
        assert_eq!(st_short.nb_bits_tot, st_full.nb_bits_tot);
    }
}
