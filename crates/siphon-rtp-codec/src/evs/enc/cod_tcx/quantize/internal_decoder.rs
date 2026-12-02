//! The internal TCX decoder of `QuantizeSpectrum` (TS 26.442 `lib_enc/cod_tcx.c`): the noise
//! filling and shaping of the quantised spectrum, the TNS synthesis, the inverse transform with
//! the windowing and overlap-add of the past frame (TCX-20, and for the TCX-only rates the two
//! TCX-10 windows), and the update of the overlap memories and the synthesis.

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    ACELP_CORE, ALDO_WINDOW, FULL_OVERLAP, INACTIVE, L_FRAME_PLUS, L_MDCT_OVLP_MAX, M, MIN_OVERLAP,
    TCX_IMDCT_HEADROOM, TCX_IMDCT_SCALE, TRANSITION_OVERLAP,
};
use crate::evs::com::basop_util::{basop_util_divide3232_scale, get_scale_factor32, sqrt16};
use crate::evs::com::codec_tcx_common::{
    tcx_formant_enhancement, tcx_get_noise_filling_tilt, tcx_invert_window_grouping,
};
use crate::evs::com::edct::edct;
use crate::evs::com::tcx_mdct::tcx_mdct_inverse;
use crate::evs::com::tcx_utils::{
    mdct_shaping, set_tns_config, tcx_noise_filling, tcx_windowing_synthesis_current_frame,
    tcx_windowing_synthesis_past_frame, AcelpTransition,
};
use crate::evs::com::tns_base::apply_tns_filter;
use crate::evs::com::tools::{copy, set16};
use crate::evs::com::window_ola::window_ola;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::tcx_utils_enc::quantize_gain;
use crate::itu::basic_ops::{
    add, l_deposit_l, l_shl, mult, mult_r, negate, round_word, shl, shr, sub,
};
use crate::itu::stl2009::l_mac0;

/// The inputs of the internal TCX decoder of `QuantizeSpectrum` (the reference's locals).
pub(super) struct InternalDecoder<'a> {
    pub a: &'a [i16],
    pub gainlpc: &'a [i16],
    pub gainlpc_e: &'a [i16],
    pub aq_old: &'a [i16],
    pub l_frame: i16,
    pub l_frame_glob: i16,
    pub l_frame_tcx: i16,
    pub l_spec: i16,
    pub overlap: i16,
    pub tcx_offset: i16,
    pub nz: i16,
    pub noise_filling_size: i16,
    pub noise_trans_width: i16,
    pub fac_ns: i16,
    pub nf_seed: i16,
    pub ener: i32,
    pub ener_e: i16,
    pub gain_tcx: i16,
    pub gain_tcx_e: i16,
    pub high_rate: bool,
    pub frame_cnt: i16,
    /// `tcxonly`: the TCX-only rates, whose short frames are two TCX-10 windows
    pub tcxonly: i8,
    /// Where the synthesis goes in `st.buf_synth`
    pub synth_at: usize,
    /// The entry of `st.tns_data` this (sub)frame's TNS filters are in
    pub tns_index: usize,
    pub f_use_tns: i8,
}

/// The size of the reference's `xn_buf16` / `xn_buf32` overlay.
const XN_BUF_LEN: usize = (L_MDCT_OVLP_MAX + L_FRAME_PLUS + L_MDCT_OVLP_MAX) as usize;

/// The internal TCX decoder of `QuantizeSpectrum`: noise filling and formant enhancement, the
/// shaping and gain, the TNS synthesis, the inverse transform with the windowing and overlap-add
/// of the past frame, the `old_out` ALDO memory and the `Txnq` memory; the synthesis is left in
/// `st.buf_synth` at `d.synth_at`.
///
/// The reference overlays one stack array as the 16-bit buffer the synthesis is built in and as
/// the 32-bit scratch the window grouping and the TNS line rearrangement use. They are never
/// live together (the 32-bit scratch is dead before the first line of the 16-bit buffer is
/// written), so the port keeps two arrays.
pub(super) fn internal_tcx_decoder(
    st: &mut EncoderState,
    mut d: InternalDecoder<'_>,
    spectrum: &mut [i32],
    spectrum_e: &mut i16,
    prm: &mut [i16],
) {
    let mut xn_buf16 = [0i16; XN_BUF_LEN];
    let mut xn_buf32 = [0i32; XN_BUF_LEN / 2];

    internal_decoder_noise_filling(st, &mut d, spectrum, spectrum_e, &mut xn_buf16, prm);

    // Noise shaping in frequency domain (1/Wz)
    // LPC gains already available
    mdct_shaping(spectrum, d.l_frame, d.gainlpc, d.gainlpc_e);

    // Apply gain
    let mut gain_tcx = d.gain_tcx;
    if sub(st.tcx_cfg.coder_type, INACTIVE) == 0 {
        gain_tcx = mult_r(gain_tcx, st.tcx_cfg.na_scale);
    }
    for value in &mut spectrum[..d.l_spec as usize] {
        *value = mpy_32_16_1(*value, gain_tcx);
    }
    *spectrum_e = add(*spectrum_e, d.gain_tcx_e);

    // backup last TCX overlap mode
    let stop = st.tcx_cfg.tcx_last_overlap_mode;
    let short_blocks = sub(d.l_frame, shr(st.l_frame, 1)) == 0 && d.tcxonly != 0;
    if short_blocks {
        let mut l = d.l_frame;
        if (st.tcx_cfg.f_is_tns_allowed != 0 && d.f_use_tns != 0) || sub(d.l_spec, d.l_frame) > 0 {
            l = d.l_spec;
        }
        tcx_invert_window_grouping(
            &mut st.tcx_cfg,
            &mut xn_buf32,
            spectrum,
            l,
            d.f_use_tns,
            st.last_core,
            stop,
            d.frame_cnt,
            0,
        );
    }

    internal_decoder_tns_synthesis(st, &d, spectrum, &mut xn_buf32, stop, short_blocks);

    // normalize spectrum to minimize IMDCT noise
    let lf = d.l_frame as usize;
    let s = get_scale_factor32(spectrum, d.l_frame);
    for value in &mut spectrum[..lf] {
        *value = l_shl(*value, s);
    }
    *spectrum_e = sub(*spectrum_e, s);

    // Compute inverse MDCT of spectrum[].
    let mut aldo: i16 = 0;
    if short_blocks {
        inverse_two_tcx10(st, &mut d, spectrum, *spectrum_e, &mut xn_buf16, stop);
    } else {
        aldo = inverse_tcx20(st, &d, spectrum, *spectrum_e, &mut xn_buf16);
    }

    internal_decoder_overlap_add(st, &d, &mut xn_buf16, aldo, stop);
    internal_decoder_update_memories(st, &d, &mut xn_buf16, aldo);
}

/// The noise filling of the internal decoder: the formant enhancement for the low rates, the
/// noise filling itself and, for the low rates, the partial recomputation of the global gain
/// (which then goes to `d.gain_tcx`).
fn internal_decoder_noise_filling(
    st: &mut EncoderState,
    d: &mut InternalDecoder<'_>,
    spectrum: &mut [i32],
    spectrum_e: &mut i16,
    xn_buf16: &mut [i16],
    prm: &mut [i16],
) {
    let l_frame = d.l_frame;
    let l_spec = d.l_spec;

    // Replication of ACELP formant enhancement for low rates
    if !d.high_rate {
        tcx_formant_enhancement(
            xn_buf16,
            d.gainlpc,
            d.gainlpc_e,
            spectrum,
            spectrum_e,
            l_frame,
            l_spec,
        );
    }

    if d.fac_ns > 0 {
        let tmp1: i16 = i16::from(d.high_rate);

        let i = tcx_get_noise_filling_tilt(
            d.a,
            M,
            l_frame,
            tmp1,
            &mut st.noise_tilt_factor,
            &mut st.stl,
        );

        tcx_noise_filling(
            spectrum,
            *spectrum_e,
            d.nf_seed,
            i,
            d.noise_filling_size,
            d.noise_trans_width,
            l_frame,
            st.noise_tilt_factor,
            d.fac_ns,
            None,
        );
    }

    if !d.high_rate {
        // partially recompute global gain (energy part), taking noise filling and formant
        // enhancement into account
        let s = sub(get_scale_factor32(spectrum, l_spec), 4);
        let mut tmp32 = l_deposit_l(1);

        for &value in &spectrum[..l_spec as usize] {
            let tmp1 = round_word(l_shl(value, s));
            tmp32 = l_mac0(tmp32, tmp1, tmp1);
        }

        let mut tmp2 = 0;
        let mut tmp1 = basop_util_divide3232_scale(d.ener, tmp32, &mut tmp2);
        tmp2 = add(tmp2, sub(d.ener_e, add(shl(sub(*spectrum_e, s), 1), 1)));
        tmp1 = sqrt16(tmp1, &mut tmp2);

        d.gain_tcx = mult(d.gain_tcx, tmp1);
        d.gain_tcx_e = add(d.gain_tcx_e, tmp2);

        quantize_gain(l_spec, &mut d.gain_tcx, &mut d.gain_tcx_e, &mut prm[0]);
    }
    // end of noise filling
}

/// The Temporal Noise Shaping synthesis of the internal decoder: the filters of
/// `st.tns_data[d.tns_index]` applied to the spectrum, and for the short blocks of the TCX-only
/// rates the lowest lines of the two windows rearranged back for them.
fn internal_decoder_tns_synthesis(
    st: &mut EncoderState,
    d: &InternalDecoder<'_>,
    spectrum: &mut [i32],
    xn_buf32: &mut [i32],
    stop: i16,
    short_blocks: bool,
) {
    if st.tcx_cfg.f_is_tns_allowed == 0 {
        return;
    }
    set_tns_config(
        &mut st.tcx_cfg,
        i8::from(sub(d.l_frame_glob, st.l_frame) == 0),
        i8::from(st.last_core == ACELP_CORE && d.frame_cnt == 0),
    );

    // Apply TNS to get the reconstructed signal
    if d.f_use_tns == 0 {
        return;
    }
    if let Some((i, j)) = st.tcx_cfg.p_current_tns_config {
        apply_tns_filter(
            &st.tcx_cfg.tns_config[i][j],
            &st.tns_data[d.tns_index],
            spectrum,
            0,
        );
    }
    if short_blocks
        && (st.tcx_cfg.tcx_last_overlap_mode != FULL_OVERLAP
            || (st.tcx_cfg.tcx_curr_overlap_mode == FULL_OVERLAP && d.frame_cnt == 0 && stop == 0))
    {
        let tmp1 = shr(d.l_spec, 1) as usize;

        // undo rearrangement of LF sub-window lines for TNS synthesis filter
        // (the reference asserts L_frame <= L_spec)
        xn_buf32[..8].copy_from_slice(&spectrum[8..16]);
        spectrum.copy_within(16..16 + tmp1 - 8, 8);
        spectrum[tmp1..tmp1 + 8].copy_from_slice(&xn_buf32[..8]);
    }
}

/// `tcx_windowing_synthesis_current_frame` for the encoder's internal decoder: the left part of
/// `signal` windowed with the ACELP's overlap (`Txnq`) and its zero-input response (`acelp_zir`,
/// `Txnq + L_frame/2`), as the reference calls it with `LPDmem->acelp_zir`, `Txnq`, no
/// `syn_overl`, the quantized LPC of the last frame and no CNG.
fn synthesis_current(
    st: &mut EncoderState,
    signal: &mut [i16],
    aq_old: &[i16],
    overlap: i16,
    left_rect: i16,
    left_mode: i16,
    acelp_zir_len: i16,
    acelp_mem_len: i16,
    last_core: i16,
) {
    let tcx_cfg = &st.tcx_cfg;
    let transition = st.lp_dmem.acelp_zir.map(|zir_at| {
        let (txnq_old, txnq_zir) = st.lp_dmem.txnq.split_at_mut(zir_at);
        AcelpTransition {
            acelp_zir: txnq_zir,
            old_syn: txnq_old,
            syn_overl: &[],
            a_zir: aq_old,
        }
    });
    tcx_windowing_synthesis_current_frame(
        signal,
        &tcx_cfg.tcx_aldo_window_2,
        tcx_cfg.tcx_mdct_window_half,
        tcx_cfg.tcx_mdct_window_minimum,
        overlap,
        tcx_cfg.tcx_mdct_window_half_length,
        tcx_cfg.tcx_mdct_window_min_length,
        left_rect,
        left_mode,
        transition,
        tcx_cfg.tcx_mdct_window_trans,
        acelp_zir_len,
        acelp_mem_len,
        last_core,
        0,
        0,
    );
}

/// `tcx_windowing_synthesis_past_frame` with the windows of the frame's configuration.
fn synthesis_past(st: &EncoderState, signal: &mut [i16], window_length: i16, right_mode: i16) {
    let tcx_cfg = &st.tcx_cfg;
    tcx_windowing_synthesis_past_frame(
        signal,
        &tcx_cfg.tcx_aldo_window_1_trunc,
        tcx_cfg.tcx_mdct_window_half,
        tcx_cfg.tcx_mdct_window_minimum,
        window_length,
        tcx_cfg.tcx_mdct_window_half_length,
        tcx_cfg.tcx_mdct_window_min_length,
        right_mode,
    );
}

/// The inverse transform of a TCX-20 frame, or of a TCX-10 frame of the rates that are not
/// TCX-only: with the ALDO window the DCT and its overlap-add, else the inverse MDCT with the
/// windowed left part. Returns the reference's `aldo` flag.
fn inverse_tcx20(
    st: &mut EncoderState,
    d: &InternalDecoder<'_>,
    spectrum: &[i32],
    spectrum_e: i16,
    xn_buf16: &mut [i16],
) -> i16 {
    let l_frame = d.l_frame;
    let lf = l_frame as usize;
    let overlap = d.overlap;
    let mut tmp4: i16 = 0;
    if d.tcx_offset < 0 {
        tmp4 = negate(d.tcx_offset);
    }
    let last_acelp = i16::from(st.last_core == ACELP_CORE);

    if st.tcx_cfg.tcx_last_overlap_mode != TRANSITION_OVERLAP {
        let mut tmp_buf = [0i32; L_FRAME_PLUS as usize];

        // DCT
        let mut q = sub(31, spectrum_e);
        edct(spectrum, &mut tmp_buf, l_frame, &mut q);

        // scale by sqrt(L / NORM_MDCT_FACTOR)
        let tmp1 = mult_r(
            shl(l_frame, 4),
            26214, /* 128.f / NORM_MDCT_FACTOR Q15 */
        ); // 4Q11
        let mut tmp2: i16 = 4;
        let tmp1 = sqrt16(tmp1, &mut tmp2);

        for value in &mut tmp_buf[..lf] {
            *value = mpy_32_16_1(*value, tmp1);
        }
        q = sub(q, tmp2);

        window_ola(
            &tmp_buf,
            xn_buf16,
            &mut q,
            &mut st.old_out,
            &mut st.q_old_out,
            l_frame,
            st.tcx_cfg.tcx_last_overlap_mode,
            st.tcx_cfg.tcx_curr_overlap_mode,
            0,
            0,
            None,
        );

        // scale output
        for value in &mut xn_buf16[..lf] {
            *value = shr(*value, q);
        }

        1
    } else {
        tcx_mdct_inverse(
            spectrum,
            sub(spectrum_e, TCX_IMDCT_SCALE + TCX_IMDCT_HEADROOM),
            xn_buf16,
            overlap,
            sub(l_frame, overlap),
            overlap,
        );

        // Windowing, overlap and add
        // Window current frame
        let left_mode = st.tcx_cfg.tcx_last_overlap_mode;
        let (acelp_zir_len, last_core) = (shr(d.l_frame_glob, 1), st.last_core);
        synthesis_current(
            st,
            xn_buf16,
            d.aq_old,
            overlap,
            last_acelp,
            left_mode,
            acelp_zir_len,
            tmp4,
            last_core,
        );
        0
    }
}

/// The inverse transform of the two TCX-10 windows of a TCX-only frame, which the decoder
/// codes grouped as one spectrum: with a minimum or half overlap on the left, two transforms
/// of the overlap's length; with a full overlap, two transforms with the special overlap of the
/// first frame of the super-frame, or else one transform with the full overlap. The synthesis
/// is built in `xn_buf16`; `d.overlap` becomes the window delay for the special overlap.
fn inverse_two_tcx10(
    st: &mut EncoderState,
    d: &mut InternalDecoder<'_>,
    spectrum: &[i32],
    spectrum_e: i16,
    xn_buf16: &mut [i16],
    stop: i16,
) {
    let l_frame = d.l_frame;
    let exponent = sub(spectrum_e, TCX_IMDCT_SCALE + TCX_IMDCT_HEADROOM);
    let mut tmp4: i16 = 0;
    if d.tcx_offset < 0 {
        tmp4 = negate(d.tcx_offset);
    }

    if st.tcx_cfg.tcx_last_overlap_mode != FULL_OVERLAP {
        // minimum or half overlap, two transforms, grouping into one window
        inverse_two_tcx10_short_overlap(st, d, spectrum, exponent, xn_buf16, stop, tmp4);
    } else if d.frame_cnt == 0 && st.tcx_cfg.tcx_curr_overlap_mode == FULL_OVERLAP {
        // special overlap attempt, two transforms, grouping into one window
        let mut win = [0i16; ((L_FRAME_PLUS + L_MDCT_OVLP_MAX) / 2) as usize];
        let l_win = shr(l_frame, 1);
        let l_spec_tcx5 = shr(l_frame.max(d.l_spec), 1);
        let l_ola = st.tcx_cfg.tcx_mdct_window_min_length;

        // Resize overlap (affect only asymmetric window)
        d.overlap = st.tcx_cfg.tcx_mdct_window_delay;
        let overlap = d.overlap;
        let (lw, lo, half_ola, half_overlap) = (
            l_win as usize,
            l_ola as usize,
            shr(l_ola, 1) as usize,
            shr(overlap, 1) as usize,
        );

        // 1st TCX-5 window, special MDCT with minimum overlap on right side
        tcx_mdct_inverse(
            spectrum,
            exponent,
            &mut win[lw..],
            0,
            sub(l_win, shr(l_ola, 1)),
            l_ola,
        );

        // copy new sub-window region not overlapping with previous window
        let n = lw + half_ola;
        xn_buf16[half_overlap..half_overlap + n].copy_from_slice(&win[lw..lw + n]);

        // 2nd TCX-5 window, regular MDCT with minimum overlap on both sides
        tcx_mdct_inverse(
            &spectrum[l_spec_tcx5 as usize..],
            exponent,
            &mut win,
            l_ola,
            sub(l_win, l_ola),
            l_ola,
        );
        let (acelp_zir_len, aq_old) = (l_win, d.aq_old);
        synthesis_current(st, &mut win, aq_old, l_ola, 0, 2, acelp_zir_len, tmp4, 1);

        let at = lw - half_ola + half_overlap;
        synthesis_past(st, &mut xn_buf16[at..], l_ola, 2);

        // add part of current sub-window overlapping with previous window
        for i in 0..lo {
            xn_buf16[at + i] = add(xn_buf16[at + i], win[i]);
        }

        // copy new sub-window region not overlapping with previous window
        let to = half_overlap + half_ola + lw;
        xn_buf16[to..to + lw].copy_from_slice(&win[lo..lo + lw]);

        // extra folding-out on left side of win, for perfect reconstruction
        for w in half_overlap..overlap as usize {
            xn_buf16[overlap as usize - 1 - w] = negate(xn_buf16[w]);
        }

        let last_core = st.last_core;
        synthesis_current(
            st,
            xn_buf16,
            aq_old,
            overlap,
            i16::from(last_core == ACELP_CORE),
            0,
            l_win,
            tmp4,
            last_core,
        );
    } else {
        // default, i.e. maximum overlap, single transform, no grouping
        let overlap = d.overlap;
        tcx_mdct_inverse(
            spectrum,
            exponent,
            xn_buf16,
            overlap,
            sub(l_frame, overlap),
            overlap,
        );

        let mut tmp1 = stop;
        if d.frame_cnt > 0 && stop == 0 && st.last_core != ACELP_CORE {
            tmp1 = 2;
        }
        let (last_core, aq_old) = (st.last_core, d.aq_old);
        synthesis_current(
            st,
            xn_buf16,
            aq_old,
            overlap,
            i16::from(last_core == ACELP_CORE),
            tmp1,
            shr(d.l_frame_glob, 1),
            tmp4,
            last_core,
        );
    }
}

/// `buffer[at + i] += window[i]` (saturating) for the samples that fall inside the buffer: a
/// window that starts before it (`at < 0`; the first window of a frame after ACELP with a left
/// fold) reads and writes in front of the buffer in the reference, where nothing is read back.
fn add_from(buffer: &mut [i16], at: i32, window: &[i16]) {
    for (i, &value) in window.iter().enumerate() {
        let position = at + i as i32;
        if position >= 0 {
            if let Some(slot) = buffer.get_mut(position as usize) {
                *slot = add(*slot, value);
            }
        }
    }
}

/// The two TCX-10 transforms of [`inverse_two_tcx10`] for a minimum or half overlap on the left:
/// each window is transformed with the overlap's length on both sides, windowed on the left
/// against the ACELP (the first) or the previous window (the second, with the minimum overlap)
/// and laid out one after the other in `xn_buf16`.
fn inverse_two_tcx10_short_overlap(
    st: &mut EncoderState,
    d: &InternalDecoder<'_>,
    spectrum: &[i32],
    exponent: i16,
    xn_buf16: &mut [i16],
    stop: i16,
    tmp4: i16,
) {
    let l_frame = d.l_frame;
    let mut win = [0i16; ((L_FRAME_PLUS + L_MDCT_OVLP_MAX) / 2) as usize];
    let l_win = shr(l_frame, 1);
    let l_spec_tcx5 = shr(l_frame.max(d.l_spec), 1);
    let mut l_ola = st.tcx_cfg.tcx_mdct_window_half_length;
    if sub(st.tcx_cfg.tcx_last_overlap_mode, MIN_OVERLAP) == 0 {
        l_ola = st.tcx_cfg.tcx_mdct_window_min_length;
    }
    let (lw, lo) = (l_win as usize, l_ola as usize);

    // zero left end of buffer
    set16(xn_buf16, 0, add(d.tcx_offset, shr(l_ola, 1)));

    for w in 0..2i16 {
        tcx_mdct_inverse(
            &spectrum[(w * l_spec_tcx5) as usize..],
            exponent,
            &mut win,
            l_ola,
            sub(l_win, l_ola),
            l_ola,
        );

        let mut tmp1 = st.tcx_cfg.tcx_last_overlap_mode;
        if w > 0 || (w == 0 && sub(stop, 2) == 0) {
            tmp1 = MIN_OVERLAP;
        }
        let tmp2 = i16::from(w == 0 && st.last_core == ACELP_CORE);
        let tmp3 = if w > 0 { 1 } else { st.last_core };
        synthesis_current(st, &mut win, d.aq_old, l_ola, tmp2, tmp1, l_win, tmp4, tmp3);

        let tmp1 = add(d.tcx_offset, w * l_win);
        // xn_buf16 + tmp1 - L_ola/2: a negative start (a frame right after ACELP with a left
        // fold) reads and writes in front of the buffer in the reference; those positions are
        // never read back, so the lines in front of the buffer are skipped
        let at = i32::from(sub(tmp1, shr(l_ola, 1)));
        if w > 0 {
            let from = at.max(0) as usize;
            synthesis_past(st, &mut xn_buf16[from..], l_ola, 2);
        }

        // add part of current sub-window overlapping with previous window
        add_from(xn_buf16, at, &win[..lo]);

        // copy new sub-window region not overlapping with previous window
        let to = (i32::from(tmp1) + i32::from(shr(l_ola, 1))).max(0) as usize;
        xn_buf16[to..to + lw].copy_from_slice(&win[lo..lo + lw]);
    }

    // To assure that no garbage values are copied to LPDmem->Txnq
    let from = add(add(l_frame, d.tcx_offset), shr(l_ola, 1));
    set16(
        &mut xn_buf16[from.max(0) as usize..],
        0,
        sub(sub(d.overlap, d.tcx_offset), shr(l_ola, 1)),
    );
}

/// Window and overlap-add the past frame when it was TCX (TCX-only frames of the half length, or
/// the transition overlap): the truncated ALDO window of the old output or the `Txnq` memory
/// windowed with the overlap's mode, and the output scaled up by the headroom.
fn internal_decoder_overlap_add(
    st: &mut EncoderState,
    d: &InternalDecoder<'_>,
    xn_buf16: &mut [i16],
    aldo: i16,
    stop: i16,
) {
    let l_frame = d.l_frame;
    let lf = l_frame as usize;
    let overlap = d.overlap;
    let ov = overlap as usize;
    let half_tcx = sub(d.l_frame_tcx, shr(st.l_frame_tcx, 1)) == 0;

    if st.last_core > ACELP_CORE
        && ((half_tcx && st.tcxonly != 0)
            || sub(st.tcx_cfg.tcx_last_overlap_mode, TRANSITION_OVERLAP) == 0)
    {
        if st.tcx_cfg.last_aldo != 0 {
            let tmp2 = add(st.q_old_out, TCX_IMDCT_HEADROOM);

            let min_len = st.tcx_cfg.tcx_mdct_window_min_length;
            let mut tmp1 = sub(overlap, min_len);
            let mut i: i16 = 0;
            while i < tmp1 {
                xn_buf16[i as usize] = shl(
                    add(
                        xn_buf16[i as usize],
                        shr(st.old_out[(i + d.nz) as usize], tmp2),
                    ),
                    TCX_IMDCT_HEADROOM,
                );
                i += 1;
            }

            // fade truncated ALDO window
            tmp1 = sub(overlap, shr(min_len, 1));
            while i < tmp1 {
                let w = st.tcx_cfg.tcx_mdct_window_minimum[(i - overlap + min_len) as usize]
                    .v
                    .re;
                let tmp3 = mult_r(shr(st.old_out[(i + d.nz) as usize], tmp2), w);
                xn_buf16[i as usize] = shl(add(xn_buf16[i as usize], tmp3), TCX_IMDCT_HEADROOM);
                i += 1;
            }
            while i < overlap {
                let w = st.tcx_cfg.tcx_mdct_window_minimum[(overlap - 1 - i) as usize]
                    .v
                    .im;
                let tmp3 = mult_r(shr(st.old_out[(i + d.nz) as usize], tmp2), w);
                xn_buf16[i as usize] = shl(add(xn_buf16[i as usize], tmp3), TCX_IMDCT_HEADROOM);
                i += 1;
            }

            while i < l_frame {
                xn_buf16[i as usize] = shl(xn_buf16[i as usize], TCX_IMDCT_HEADROOM);
                i += 1;
            }
        } else {
            let mut stop = stop;
            if d.frame_cnt > 0
                && stop == 0
                && st.tcx_cfg.tcx_curr_overlap_mode == 0
                && st.last_core != ACELP_CORE
            {
                stop = 2; // use minimum overlap between the two TCX-10 windows
            }

            let mut tmp1 = stop;
            if stop == 0 || sub(st.tcx_cfg.tcx_last_overlap_mode, MIN_OVERLAP) == 0 {
                tmp1 = st.tcx_cfg.tcx_last_overlap_mode;
            }

            tcx_windowing_synthesis_past_frame(
                &mut st.lp_dmem.txnq,
                &st.tcx_cfg.tcx_aldo_window_1_trunc,
                st.tcx_cfg.tcx_mdct_window_half,
                st.tcx_cfg.tcx_mdct_window_minimum,
                overlap,
                st.tcx_cfg.tcx_mdct_window_half_length,
                st.tcx_cfg.tcx_mdct_window_min_length,
                tmp1,
            );

            for i in 0..ov {
                xn_buf16[i] = shl(add(xn_buf16[i], st.lp_dmem.txnq[i]), TCX_IMDCT_HEADROOM);
            }

            for value in &mut xn_buf16[ov..lf.max(ov)] {
                *value = shl(*value, TCX_IMDCT_HEADROOM);
            }
        }
    } else if aldo == 0 {
        for value in &mut xn_buf16[..lf] {
            *value = shl(*value, TCX_IMDCT_HEADROOM);
        }
    }
}

/// The memory updates at the end of the internal decoder: the ALDO window memory `old_out` for a
/// switch to the ALDO windows, the `Txnq` overlap memory and the synthesis.
fn internal_decoder_update_memories(
    st: &mut EncoderState,
    d: &InternalDecoder<'_>,
    xn_buf16: &mut [i16],
    aldo: i16,
) {
    let lf = d.l_frame as usize;
    let overlap = d.overlap;
    let ov = overlap as usize;
    let half_tcx = sub(d.l_frame_tcx, shr(st.l_frame_tcx, 1)) == 0;

    if aldo == 0 && ((half_tcx && d.frame_cnt > 0) || !half_tcx) {
        // Compute windowed synthesis in case of switching to ALDO windows in next frame
        let nzu = d.nz as usize;
        for i in 0..nzu {
            st.old_out[i] = shr(xn_buf16[lf - nzu + i], TCX_IMDCT_HEADROOM);
        }
        copy(&xn_buf16[lf..], &mut st.old_out[nzu..], overlap);
        set16(&mut st.old_out[nzu + ov..], 0, d.nz);

        tcx_windowing_synthesis_past_frame(
            &mut st.old_out[nzu..],
            &st.tcx_cfg.tcx_aldo_window_1_trunc,
            st.tcx_cfg.tcx_mdct_window_half,
            st.tcx_cfg.tcx_mdct_window_minimum,
            overlap,
            st.tcx_cfg.tcx_mdct_window_half_length,
            st.tcx_cfg.tcx_mdct_window_min_length,
            st.tcx_cfg.tcx_curr_overlap_mode,
        );

        // If current overlap mode = FULL_OVERLAP -> ALDO_WINDOW
        if sub(st.tcx_cfg.tcx_curr_overlap_mode, FULL_OVERLAP) == 0 {
            for i in 0..nzu {
                st.old_out[nzu + ov + i] = shr(
                    mult_r(
                        xn_buf16[lf - 1 - i],
                        st.tcx_cfg.tcx_aldo_window_1[nzu - 1 - i],
                    ),
                    TCX_IMDCT_HEADROOM,
                );
            }
            st.tcx_cfg.tcx_curr_overlap_mode = ALDO_WINDOW;
        }

        st.q_old_out = -TCX_IMDCT_HEADROOM;
    }
    st.tcx_cfg.last_aldo = aldo;

    // Update Txnq
    if st.tcx_cfg.last_aldo == 0 {
        copy(&xn_buf16[lf..], &mut st.lp_dmem.txnq, overlap);
    }

    // Output
    let from = (shr(overlap, 1) - d.tcx_offset) as usize;
    let n = d.l_frame_glob as usize;
    st.buf_synth[d.synth_at..d.synth_at + n].copy_from_slice(&xn_buf16[from..from + n]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_overlay_buffer_holds_the_overlaps_and_a_frame() {
        assert_eq!(
            XN_BUF_LEN,
            (L_MDCT_OVLP_MAX + L_FRAME_PLUS + L_MDCT_OVLP_MAX) as usize
        );
    }

    #[test]
    fn a_window_that_starts_before_the_buffer_adds_only_its_inside_samples() {
        let mut buffer = [1i16; 8];
        add_from(&mut buffer, -2, &[10, 20, 30, 40]);
        assert_eq!(buffer[..3], [31, 41, 1]);
        add_from(&mut buffer, 6, &[1, 1, 1, 1]);
        assert_eq!(buffer[5..], [1, 2, 2]);
        add_from(&mut buffer, 0, &[i16::MAX]);
        assert_eq!(buffer[0], i16::MAX);
    }
}
