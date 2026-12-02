//! TS 26.442 `lib_enc/ext_sig_ana.c`: the signal analysis of the TCX-only rates
//! (`core_signal_analysis_high_bitrate`): the input copy, the TCX LTP, the pre-emphasis, the
//! decision of the transform and overlap lengths, the MDCT of the TCX-20 frame, or of the TCX-10
//! frame's two windows (each a TCX-10 or two TCX-5 windows), the TNS analysis and the LPC
//! analysis of each window.
//!
//! `Overflow` / `Carry`: `HBAutocorrelation` tracks and reads `Overflow` internally; nothing
//! else here reads either.
//!
//! The reference passes `Aw` and `shift`, which it does not use; they are not taken.

use crate::evs::basop::l_extract_lc;
use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    ACELP_CORE, ALDO_WINDOW, FULL_OVERLAP, HALF_OVERLAP, HQ_96K, LTPSIZE, L_FRAME_PLUS, L_INP_MEM,
    L_MDCT_OVLP_MAX, L_SUBFR, M, MIN_OVERLAP, NOISE_FILL_RANGES, NPRM_DIV, N_MAX, N_TCX10_MAX,
    TCX_10, TCX_20, TCX_5, TRANSITION_OVERLAP,
};
use crate::evs::com::basop_util::isqrt16;
use crate::evs::com::edct::edct;
use crate::evs::com::lag_wind::adapt_lag_wind;
use crate::evs::com::lpc_tools::e_lpc_lev_dur;
use crate::evs::com::lsf_tools::e_lpc_a_lsp_conversion;
use crate::evs::com::tcx_mdct::tcx_mdct;
use crate::evs::com::tcx_utils::window_signal;
use crate::evs::com::tools::{copy, scale_sig};
use crate::evs::com::wtda::wtda;
use crate::evs::enc::cod_tcx::{encode_frame_tns_data, hb_autocorrelation, tns_analysis};
use crate::evs::enc::igf_enc::igf_enc_reset_tcx10_bit_counter;
use crate::evs::enc::scale_enc::preemph_scaled;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::tcx_ltp_enc::tcx_ltp_encode_into;
use crate::evs::enc::tcx_utils_enc::{analyze_power_spectrum, process_igf};
use crate::itu::basic_ops::{add, l_mult, l_sub, mult_r, shl, shr, sub};
use crate::itu::stl2009::{div_l, mac_r};

/// The window and transform buffers of one run of the analysis (the reference's stack arrays
/// and its `left_overlap` / `right_overlap`).
struct Scratch {
    tcx20_win: [i16; (N_MAX + L_MDCT_OVLP_MAX) as usize],
    mdst_win: [i16; (N_MAX + L_MDCT_OVLP_MAX) as usize],
    power_spec: [i32; N_MAX as usize],
    power_spec_e: i16,
    tcx5_win: [i16; 2 * N_TCX10_MAX as usize],
    interleave_buf: [i32; N_TCX10_MAX as usize],
    left_overlap: i16,
    right_overlap: i16,
}

/// How the frame is cut into transforms: the number of windows, the transform of each
/// (`TCX_20`, `TCX_10` or `TCX_5`, meaning two TCX-5 windows), the overlap between the windows
/// and the pitch and voicing the LPC analysis of each window uses.
struct Layout {
    n_subframes: i16,
    transform_type: [i16; 2],
    overlap_mode: [i16; 3],
    alw_pitch_lag_12k8: [i16; 2],
    alw_voicing: [i16; 2],
}

/// The reference's input signal processing of `core_signal_analysis_high_bitrate`: the copy of
/// the new samples, the TCX LTP, the pre-emphasis and the rescaling of the memories.
fn analysis_input(
    st: &mut EncoderState,
    new_samples: &[i16],
    t_op: &[i16],
    param_core: &mut [i16],
    ltp_bits: &mut i16,
    l_frame: i16,
    q_new: &mut i16,
) {
    // Copy Samples
    let new_speech_at = st.new_speech_enc;
    copy(
        new_samples,
        &mut st.buf_speech_enc[new_speech_at..],
        l_frame,
    );
    scale_sig(&mut st.buf_speech_enc[new_speech_at..], l_frame, 1);

    // TCX-LTP
    let tmp8: i8 = i8::from(l_sub(st.sr_core, 25600) > 0);
    let lookahead = usize::try_from(st.encoder_lookahead_enc).unwrap_or(0);
    let (tcxltp, tcxonly, tcx_mode, last_core) = (st.tcxltp, st.tcxonly, st.tcx_mode, st.last_core);
    let (speech_at, speech_ltp_at) = (st.speech_enc + lookahead, st.speech_ltp + lookahead);
    let (pit_min, pit_fr1, pit_fr2, pit_max, pit_res_max) = (
        st.pit_min,
        st.pit_fr1,
        st.pit_fr2,
        st.pit_max,
        st.pit_res_max,
    );
    let ltp_at = (1 + NOISE_FILL_RANGES) as usize;
    tcx_ltp_encode_into(
        st,
        tcxltp,
        tcxonly,
        tcx_mode,
        l_frame,
        L_SUBFR,
        speech_at,
        speech_ltp_at,
        speech_at, // wsp: the reference passes the speech
        t_op[1],
        last_core,
        pit_min,
        pit_fr1,
        pit_fr2,
        pit_max,
        pit_res_max,
        tmp8,
        None,
        M,
        true,
        &mut param_core[ltp_at..ltp_at + LTPSIZE as usize],
        ltp_bits,
    );

    let new_speech_pe_at = st.new_speech_enc_pe;
    let source = &st.buf_speech_enc[speech_at..speech_at + l_frame as usize];
    st.buf_speech_enc_pe[new_speech_pe_at..new_speech_pe_at + l_frame as usize]
        .copy_from_slice(source);

    let (preemph_fac, coder_type_raw) = (st.preemph_fac, st.coder_type_raw);
    preemph_scaled(
        &mut st.buf_speech_enc_pe[new_speech_pe_at..], // input: Q0, output: Q_new - 1
        q_new,
        &mut st.mem_preemph_enc,
        &mut st.q_max_enc,
        preemph_fac,
        1, // preemph_bits = output scaling
        0,
        2,
        l_frame,
        coder_type_raw,
        1,
    );

    let q_exp = sub(*q_new, st.prev_q_new);

    // Rescale Memory
    scale_sig(&mut st.old_inp_16k, L_INP_MEM, sub(*q_new, st.q_old));
    if q_exp != 0 {
        let n = add(st.encoder_past_samples_enc, st.encoder_lookahead_enc);
        scale_sig(&mut st.buf_speech_enc_pe, n, q_exp);
        let mut mem_wsp = [st.mem_wsp_enc];
        scale_sig(&mut mem_wsp, 1, q_exp);
        st.mem_wsp_enc = mem_wsp[0];
    }

    if sub(st.tcx_mode, TCX_10) == 0 {
        param_core.copy_within(
            ltp_at..ltp_at + LTPSIZE as usize,
            NPRM_DIV as usize + ltp_at,
        );
    }
}

/// The decision matrix for the transform and overlap length.
fn transform_layout(st: &EncoderState, voicing: &[i16], pitch: &[i16]) -> Layout {
    let last_overlap = st.tcx_cfg.tcx_last_overlap_mode;
    let curr_overlap = st.tcx_cfg.tcx_curr_overlap_mode;
    let mut layout = Layout {
        n_subframes: 0,
        transform_type: [0; 2],
        overlap_mode: [0; 3],
        alw_pitch_lag_12k8: [pitch[0], pitch[1]],
        alw_voicing: [voicing[0], voicing[1]],
    };
    let alw_pitch_lag_12k8_wc = layout.alw_pitch_lag_12k8[0].min(layout.alw_pitch_lag_12k8[1]);
    let alw_voicing_wc = layout.alw_voicing[0].max(layout.alw_voicing[1]);
    layout.overlap_mode[0] = last_overlap; // Overlap between the last and the current frame

    if sub(st.tcx_mode, TCX_20) == 0 {
        layout.n_subframes = 1;
        layout.transform_type[0] = TCX_20;
        layout.overlap_mode[1] = curr_overlap; // Overlap between the current and the next frame
        layout.alw_pitch_lag_12k8[0] = alw_pitch_lag_12k8_wc;
        layout.alw_voicing[0] = alw_voicing_wc;
        return layout;
    }

    layout.n_subframes = 2;
    if sub(curr_overlap, FULL_OVERLAP) == 0 {
        layout.transform_type = [TCX_5, TCX_10];

        layout.overlap_mode[1] = MIN_OVERLAP; // Overlap between 2nd and 3rd sub-frame
        if sub(last_overlap, HALF_OVERLAP) == 0 {
            layout.overlap_mode[1] = HALF_OVERLAP;
        }
    } else if sub(last_overlap, FULL_OVERLAP) == 0 {
        layout.transform_type = [TCX_10, TCX_5];

        layout.overlap_mode[1] = MIN_OVERLAP; // Overlap between 1st and 2nd sub-frame
        if sub(curr_overlap, HALF_OVERLAP) == 0 {
            layout.overlap_mode[1] = HALF_OVERLAP;
        }
    } else {
        layout.transform_type = [TCX_5, TCX_5];

        layout.overlap_mode[1] = MIN_OVERLAP; // Overlap between 2nd and 3rd sub-frame
        if sub(last_overlap, HALF_OVERLAP) == 0 && sub(curr_overlap, HALF_OVERLAP) == 0 {
            layout.overlap_mode[1] = HALF_OVERLAP;
        }
    }
    layout.overlap_mode[2] = curr_overlap; // Overlap between the current and the next frame
    layout
}

/// The MDCT of a window of two TCX-5 blocks: the windowed frame is folded at its outer edges and
/// each half transformed with a rectangular overlap on the side of the other block and the
/// minimum overlap outside. `spectrum` is the window's `spectrum[frameno]` and `l_subframe` the
/// length of the windowed frame.
fn transform_two_tcx5(
    st: &EncoderState,
    scratch: &mut Scratch,
    spectrum: &mut [i32],
    spectrum_e: &mut i16,
    l_subframe: &mut i16,
) {
    let tcx5_size_fb = st.tcx_cfg.tcx5_size_fb;
    let folding_offset = shr(scratch.left_overlap, 1);
    let fo = folding_offset as usize;
    let win = &mut scratch.tcx20_win;

    // Outter left folding
    for i in 0..fo {
        win[fo + i] = sub(win[fo + i], win[fo - 1 - i]);
    }
    // Outter right folding
    let tmp = shr(scratch.right_overlap, 1) as usize;
    let ls = *l_subframe as usize;
    for i in 0..tmp {
        win[ls + fo - 1 - i] = add(win[ls + fo - 1 - i], win[ls + fo + i]);
    }

    // 2xTCX5
    *l_subframe = tcx5_size_fb;

    let mut win_at = 0usize;
    let mut spec_line = 0usize;
    for i in 0..2i16 {
        // equivalent to: i == 0 ? RECTANGULAR_OVERLAP : MIN_OVERLAP
        let left_mode = mac_r(-(1 << 16), 3 << 8, shl(i, 7));
        // equivalent to: sub(i, 1) == 0 ? RECTANGULAR_OVERLAP : MIN_OVERLAP
        let right_mode = mac_r(2 << 16, -(3 << 8), shl(i, 7));
        window_signal(
            &st.tcx_cfg,
            folding_offset,
            left_mode,
            right_mode,
            &mut scratch.left_overlap,
            &mut scratch.right_overlap,
            &scratch.tcx20_win[win_at..],
            0,
            l_subframe,
            &mut scratch.tcx5_win,
            1,
        );
        *spectrum_e = 16;
        tcx_mdct(
            &scratch.tcx5_win,
            &mut spectrum[spec_line..],
            spectrum_e,
            scratch.left_overlap,
            sub(
                *l_subframe,
                shr(add(scratch.left_overlap, scratch.right_overlap), 1),
            ),
            scratch.right_overlap,
        );

        win_at += tcx5_size_fb as usize;
        spec_line += tcx5_size_fb as usize;
    }
}

/// The MDCT of a TCX-20 or TCX-10 window: the ALDO-window DCT (with the MDST window kept for the
/// power spectrum) for a TCX-20 frame that does not follow a transition window, else the MDCT of
/// the windowed frame; then, for a TCX-20 frame at the rates that use it or with IGF, the power
/// spectrum.
fn transform_tcx20_or_tcx10(
    st: &mut EncoderState,
    scratch: &mut Scratch,
    layout: &Layout,
    frameno: usize,
    window_at: usize,
    l_frame_tcx: i16,
    spectrum: &mut [i32],
    spectrum_e: &mut [i16],
    l_subframe: &mut i16,
) {
    let spec_at = frameno * N_TCX10_MAX as usize;
    let lpc_left_overlap_mode = lpc_overlap_mode(layout.overlap_mode[frameno]);
    let lpc_right_overlap_mode = lpc_overlap_mode(layout.overlap_mode[frameno + 1]);

    // the reference asserts transform_type is TCX_10 or TCX_20
    spectrum_e[frameno] = 16;
    if sub(layout.transform_type[frameno], TCX_20) == 0
        && sub(st.tcx_cfg.tcx_last_overlap_mode, TRANSITION_OVERLAP) != 0
    {
        let mut tmp_buf = [0i32; L_FRAME_PLUS as usize];
        let mut q: i16 = 0;
        let mut q_old_wtda: i16 = 0;

        wtda(
            &mut st.input_buff,
            st.new_speech_tcx,
            &mut q,
            &mut tmp_buf,
            None,
            &mut q_old_wtda,
            layout.overlap_mode[frameno],
            layout.overlap_mode[frameno + 1],
            l_frame_tcx,
        );

        window_signal(
            &st.tcx_cfg,
            st.tcx_cfg.tcx_offset_fb,
            lpc_left_overlap_mode,
            lpc_right_overlap_mode,
            &mut scratch.left_overlap,
            &mut scratch.right_overlap,
            &st.input_buff,
            window_at,
            l_subframe,
            &mut scratch.mdst_win,
            1,
        );

        // scale by NORM_MDCT_FACTOR / L
        let mut tmp1 = mult_r(
            shl(*l_subframe, 4),
            26214, /* 128.f / NORM_MDCT_FACTOR Q15 */
        ); // 4Q11
        let mut tmp2: i16 = 4;
        tmp1 = isqrt16(tmp1, &mut tmp2);

        for value in &mut tmp_buf[..*l_subframe as usize] {
            *value = mpy_32_16_1(*value, tmp1);
        }
        q = sub(q, tmp2);

        // DCT
        edct(&tmp_buf, &mut spectrum[spec_at..], *l_subframe, &mut q);
        // (the reference writes `*spectrum_e`, which is the first window's)
        spectrum_e[0] = sub(31, q);
    } else {
        tcx_mdct(
            &scratch.tcx20_win,
            &mut spectrum[spec_at..],
            &mut spectrum_e[frameno],
            scratch.left_overlap,
            sub(
                *l_subframe,
                shr(add(scratch.left_overlap, scratch.right_overlap), 1),
            ),
            scratch.right_overlap,
        );
    }

    // For TCX20 at bitrates up to 64 kbps we need the power spectrum
    if sub(st.tcx_mode, TCX_20) == 0 && (l_sub(st.total_brate, HQ_96K) < 0 || st.igf != 0) {
        let use_mdst = sub(st.tcx_mode, TCX_20) == 0
            && sub(st.tcx_cfg.tcx_last_overlap_mode, TRANSITION_OVERLAP) != 0;
        let core_frame_length = div_l(l_mult(*l_subframe, st.l_frame), st.l_frame_tcx);

        // Compute noise-measure flags for spectrum filling and quantization
        let p_mdst_win: &[i16] = if use_mdst {
            &scratch.mdst_win
        } else {
            &scratch.tcx20_win
        };
        analyze_power_spectrum(
            st,
            core_frame_length,
            *l_subframe,
            scratch.left_overlap,
            scratch.right_overlap,
            &spectrum[spec_at..],
            spectrum_e[frameno],
            p_mdst_win,
            &mut scratch.power_spec,
            &mut scratch.power_spec_e,
        );
    }
}

/// The overlap mode the LPC analysis windows with: the ALDO window is analysed as the full
/// overlap.
fn lpc_overlap_mode(overlap_mode: i16) -> i16 {
    if sub(overlap_mode, ALDO_WINDOW) == 0 {
        FULL_OVERLAP
    } else {
        overlap_mode
    }
}

/// The reference's `core_signal_analysis_high_bitrate`: analyse the frame of `new_samples`
/// (`l_frame` core samples, `l_frame_tcx` at the output rate) for the TCX-only rates.
///
/// `t_op` are the open-loop pitch values scaled for quantisation, `voicing` and `pitch` the
/// open-loop gains and pitch values of the two halves. The LSPs of the end (`lsp_new`) and the
/// middle (`lsp_mid`) of the frame, the TNS values of each window (`tns_size`, `tns_bits`), the
/// LTP data in `param_core` (`NOISE_FILL_RANGES + 1` in front of it the gain; for a TCX-10 frame
/// repeated for the second window) with its bits in `ltp_bits`, the MDCT spectra (the first
/// window in `spectrum[..]`, the second `N_TCX10_MAX` lines on, with `spectrum_e`) and the
/// scaling `q_new` are the outputs.
pub fn core_signal_analysis_high_bitrate(
    st: &mut EncoderState,
    new_samples: &[i16],
    t_op: &[i16],
    voicing: &[i16],
    pitch: &[i16],
    lsp_new: &mut [i16],
    lsp_mid: &mut [i16],
    tns_size: &mut [i16],
    tns_bits: &mut [i16],
    param_core: &mut [i16],
    ltp_bits: &mut i16,
    l_frame: i16,
    l_frame_tcx: i16,
    spectrum: &mut [i32],
    spectrum_e: &mut [i16],
    q_new: &mut i16,
) {
    let mut scratch = Scratch {
        tcx20_win: [0; (N_MAX + L_MDCT_OVLP_MAX) as usize],
        mdst_win: [0; (N_MAX + L_MDCT_OVLP_MAX) as usize],
        power_spec: [0; N_MAX as usize],
        power_spec_e: 0,
        tcx5_win: [0; 2 * N_TCX10_MAX as usize],
        interleave_buf: [0; N_TCX10_MAX as usize],
        left_overlap: -1,
        right_overlap: -1,
    };
    let mut r_h = [0i16; M as usize + 1];
    let mut r_l = [0i16; M as usize + 1];
    let mut r = [0i32; M as usize + 1];
    let mut a = [0i16; M as usize + 1];

    let tcx10_size_fb = shl(st.tcx_cfg.tcx5_size_fb, 1);
    let tcx5_size_fb = st.tcx_cfg.tcx5_size_fb;
    let tcx10_size = shl(st.tcx_cfg.tcx5_size, 1);

    // Input Signal Processing: copy, HP filter, pre-emphasis; TCX-LTP
    analysis_input(st, new_samples, t_op, param_core, ltp_bits, l_frame, q_new);

    // Decision matrix for the transform and overlap length
    let layout = transform_layout(st, voicing, pitch);
    if sub(layout.transform_type[0], TCX_20) != 0 {
        igf_enc_reset_tcx10_bit_counter(&mut st.h_igf_enc);
    }

    // Get MDCT output and TNS parameters. Apply TNS in the spectrum if needed
    for frameno in 0..layout.n_subframes {
        let fu = frameno as usize;
        let spec_at = fu * N_TCX10_MAX as usize;
        let mut l_subframe = l_frame_tcx;
        if sub(layout.n_subframes, 1) != 0 {
            l_subframe = shr(l_frame_tcx, 1);
        }
        let lpc_left_overlap_mode = lpc_overlap_mode(layout.overlap_mode[fu]);
        let lpc_right_overlap_mode = lpc_overlap_mode(layout.overlap_mode[fu + 1]);

        let window_at = st.speech_tcx + fu * tcx10_size_fb as usize;
        if sub(layout.transform_type[fu], TCX_20) != 0
            || sub(st.tcx_cfg.tcx_last_overlap_mode, TRANSITION_OVERLAP) == 0
        {
            // Windowing of the 2xTCX5 subframes or 1xTCX10 or 1xTCX20
            window_signal(
                &st.tcx_cfg,
                st.tcx_cfg.tcx_offset_fb,
                layout.overlap_mode[fu],
                layout.overlap_mode[fu + 1],
                &mut scratch.left_overlap,
                &mut scratch.right_overlap,
                &st.input_buff,
                window_at,
                &mut l_subframe,
                &mut scratch.tcx20_win,
                1,
            );
        }

        if sub(layout.transform_type[fu], TCX_5) == 0 {
            transform_two_tcx5(
                st,
                &mut scratch,
                &mut spectrum[spec_at..],
                &mut spectrum_e[fu],
                &mut l_subframe,
            );
        } else {
            transform_tcx20_or_tcx10(
                st,
                &mut scratch,
                &layout,
                fu,
                window_at,
                l_frame_tcx,
                spectrum,
                spectrum_e,
                &mut l_subframe,
            );
        }

        let coded_lines = st.tcx_cfg.tcx_coded_lines;
        tns_analysis(
            &mut st.tcx_cfg,
            l_frame_tcx,
            coded_lines,
            layout.transform_type[fu],
            i8::from(fu == 0 && st.last_core == ACELP_CORE),
            &mut spectrum[spec_at..],
            &mut st.tns_data[fu],
            &mut st.f_use_tns[fu],
            None,
        );

        encode_frame_tns_data(
            st,
            fu,
            param_core,
            add(add(frameno * NPRM_DIV, 1 + NOISE_FILL_RANGES), LTPSIZE),
            &mut tns_size[fu],
            &mut tns_bits[fu],
        );

        if sub(layout.transform_type[fu], TCX_5) == 0 {
            // group sub-windows: interleave bins according to their frequencies
            let line = &mut spectrum[spec_at..];
            for i in 0..tcx5_size_fb as usize {
                scratch.interleave_buf[2 * i] = line[i];
                scratch.interleave_buf[2 * i + 1] = line[tcx5_size_fb as usize + i];
            }
            line[..tcx10_size_fb as usize]
                .copy_from_slice(&scratch.interleave_buf[..tcx10_size_fb as usize]);
        }

        // LPC analysis
        hb_autocorrelation(
            &st.tcx_cfg,
            lpc_left_overlap_mode,
            lpc_right_overlap_mode,
            &st.buf_speech_enc_pe,
            st.speech_enc_pe + fu * tcx10_size as usize,
            shr(l_frame, sub(layout.n_subframes, 1)),
            &mut r,
            M,
        );

        for i in 0..=M as usize {
            (r_h[i], r_l[i]) = l_extract_lc(r[i]);
        }

        adapt_lag_wind(
            &mut r_h,
            &mut r_l,
            M,
            layout.alw_pitch_lag_12k8[fu],
            layout.alw_voicing[fu],
            st.sr_core,
        );

        e_lpc_lev_dur(&r_h, &r_l, &mut a, None, M, None);

        let lsp_old = st.lspold_enc;
        let lsp: &mut [i16] = if layout.n_subframes - 1 - frameno == 0 {
            lsp_new
        } else {
            lsp_mid
        };
        e_lpc_a_lsp_conversion(&a, lsp, &lsp_old, M);

        if st.igf != 0 {
            let is_tns_active = i16::from(st.f_use_tns[fu]);
            let is_transition = i16::from(st.last_core == ACELP_CORE);
            process_igf(
                st,
                &mut spectrum[spec_at..],
                spectrum_e[fu],
                &mut scratch.power_spec,
                scratch.power_spec_e,
                i16::from(layout.transform_type[fu] == TCX_20),
                is_tns_active,
                is_transition,
                frameno,
            );
        }
    }

    // Copy memory
    st.lspold_enc.copy_from_slice(&lsp_new[..M as usize]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::RECTANGULAR_OVERLAP;

    fn layout_of(tcx_mode: i16, last: i16, curr: i16) -> Layout {
        let mut st = Box::new(EncoderState::zeroed());
        st.tcx_mode = tcx_mode;
        st.tcx_cfg.tcx_last_overlap_mode = last;
        st.tcx_cfg.tcx_curr_overlap_mode = curr;
        transform_layout(&st, &[10, 20, 30], &[40, 30, 20])
    }

    #[test]
    fn a_tcx20_frame_is_one_window_with_the_worst_case_pitch_and_voicing() {
        let layout = layout_of(TCX_20, FULL_OVERLAP, HALF_OVERLAP);
        assert_eq!(layout.n_subframes, 1);
        assert_eq!(layout.transform_type[0], TCX_20);
        assert_eq!(layout.overlap_mode[..2], [FULL_OVERLAP, HALF_OVERLAP]);
        assert_eq!(layout.alw_pitch_lag_12k8[0], 30);
        assert_eq!(layout.alw_voicing[0], 20);
    }

    #[test]
    fn a_tcx10_frame_cuts_into_tcx5_and_tcx10_windows_by_the_overlaps() {
        // full overlap at the end: two TCX-5 windows, then a TCX-10 window
        let layout = layout_of(TCX_10, HALF_OVERLAP, FULL_OVERLAP);
        assert_eq!(layout.n_subframes, 2);
        assert_eq!(layout.transform_type, [TCX_5, TCX_10]);
        assert_eq!(
            layout.overlap_mode,
            [HALF_OVERLAP, HALF_OVERLAP, FULL_OVERLAP]
        );

        // full overlap at the start: a TCX-10 window, then two TCX-5 windows
        let layout = layout_of(TCX_10, FULL_OVERLAP, HALF_OVERLAP);
        assert_eq!(layout.transform_type, [TCX_10, TCX_5]);
        assert_eq!(
            layout.overlap_mode,
            [FULL_OVERLAP, HALF_OVERLAP, HALF_OVERLAP]
        );
        let layout = layout_of(TCX_10, FULL_OVERLAP, MIN_OVERLAP);
        assert_eq!(layout.overlap_mode[1], MIN_OVERLAP);

        // no full overlap: two TCX-5 windows, the half overlap between them only if both
        let layout = layout_of(TCX_10, HALF_OVERLAP, HALF_OVERLAP);
        assert_eq!(layout.transform_type, [TCX_5, TCX_5]);
        assert_eq!(layout.overlap_mode[1], HALF_OVERLAP);
        let layout = layout_of(TCX_10, HALF_OVERLAP, MIN_OVERLAP);
        assert_eq!(layout.overlap_mode[1], MIN_OVERLAP);
    }

    #[test]
    fn the_aldo_window_is_analysed_as_the_full_overlap() {
        assert_eq!(lpc_overlap_mode(ALDO_WINDOW), FULL_OVERLAP);
        assert_eq!(lpc_overlap_mode(MIN_OVERLAP), MIN_OVERLAP);
        assert_eq!(lpc_overlap_mode(RECTANGULAR_OVERLAP), RECTANGULAR_OVERLAP);
    }
}
