//! TS 26.442 `lib_enc/core_enc_ol.c`, the MODE2 branch of `core_acelp_tcx20_switching`: the
//! ACELP / TCX20 decision of a native MODE2 frame from an estimate of the SNR each core would
//! reach (the TCX SNR from the spectrum shaped with the LPC envelope, the ACELP SNR from the
//! long-term prediction gain of the weighted speech).
//!
//! `Overflow`: nothing here reads it. `Carry`: `get_gain` accumulates through the carry operators,
//! the state's `stl` flags are threaded through.

use crate::evs::basop::{mpy_32_16_1, mpy_32_16_r};
use crate::evs::cnst::{
    ACELP_CORE, FDNS_NPTS, L_FRAME16K, L_FRAME_PLUS, L_MDCT_OVLP_MAX, L_SUBFR, M, N_MAX,
    TCX_20_CORE,
};
use crate::evs::com::basop_util::{basop_util_inv_log2, basop_util_log2};
use crate::evs::com::get_gain::get_gain;
use crate::evs::com::tcx_mdct::tcx_mdct;
use crate::evs::com::tcx_utils::{get_inv_frame_len, lpc2mdct, mdct_shaping, Lpc2MdctOutputs};
use crate::evs::com::weight_a::weight_a;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    add, div_s, extract_h, l_add, l_deposit_h, l_deposit_l, l_mac, l_shl, l_shr, l_sub, mult,
    mult_r, norm_l, round_word, shl, shr, sub,
};
use crate::itu::stl2009::l_mac0;
use crate::CodecError;

/// The frame inputs of the decision that are not the state (the reference's arguments).
pub(super) struct SnrInput<'a> {
    pub vad_flag: i16,
    pub sp_aud_decision0: i16,
    pub non_sta_x: i16,
    pub pitch_fr: &'a [i16],
    pub voicing_fr: &'a [i16],
    pub curr_flatness: i16,
    pub a_q_tcx: &'a [i16],
    pub stab_fac: i16,
    pub q_new: i16,
    pub shift: i16,
}

/// The TCX SNR (Q8, `snr_tcx`) and the TCX offset (`offset_tcx`, Q16) of the frame.
fn estimate_tcx_snr(st: &mut EncoderState, input: &SnrInput<'_>) -> Result<(i16, i32), CodecError> {
    const BAD: CodecError = CodecError::Malformed("core_acelp_tcx20_switching frame geometry");
    let mut xn_buf = [0i16; (L_MDCT_OVLP_MAX + L_FRAME_PLUS + L_MDCT_OVLP_MAX) as usize];
    let mut gainlpc = [0i16; FDNS_NPTS as usize];
    let mut gainlpc_e = [0i16; FDNS_NPTS as usize];
    let mut en = [0i32; (N_MAX / 4) as usize];
    let mut spectrum_long = [0i32; N_MAX as usize];
    let mut ap = [0i16; M as usize + 1];

    let mut l_frame = st.l_frame;
    let mut tcx_offset = st.tcx_cfg.tcx_offset;

    let mut target: i32 = 0x14C_315C; // 1000.f * log2(10)/10 (15Q16)
    if l_sub(st.sr_core, 16000) == 0 || l_sub(st.sr_core, 12800) == 0 {
        target = 0x11A_5D28; // 850.f * log2(10)/10 (15Q16)
    }
    if st.narrow_band != 0 {
        target = 0xA6_18AE; // 500f * log2(10)/10 (15Q16)
    }

    if sub(st.last_core, ACELP_CORE) == 0 {
        l_frame = add(l_frame, tcx_offset);
        tcx_offset = st.tcx_cfg.lfac_next.min(0);
        l_frame = sub(l_frame, tcx_offset);
    }
    let l_frame_4 = shr(l_frame, 2);
    let overlap = st.tcx_cfg.tcx_mdct_window_delay;
    let frame_length = usize::try_from(l_frame).map_err(|_| BAD)?;
    let overlap_length = usize::try_from(overlap).map_err(|_| BAD)?;
    if frame_length + overlap_length > xn_buf.len() || frame_length > N_MAX as usize {
        return Err(CodecError::Malformed(
            "core_acelp_tcx20_switching frame length",
        ));
    }

    // Copy(st->speech_ltp + (tcx_offset - (overlap >> 1)), xn_buf, L_frame + overlap)
    let source = st.speech_ltp as isize + isize::from(sub(tcx_offset, shr(overlap, 1)));
    let source = usize::try_from(source).map_err(|_| BAD)?;
    let copy_length = frame_length + overlap_length;
    xn_buf[..copy_length].copy_from_slice(
        st.buf_speech_ltp
            .get(source..source + copy_length)
            .ok_or(CodecError::Malformed("core_acelp_tcx20_switching speech"))?,
    );

    let half = shr(overlap, 1);
    let (half_length, window) = (
        usize::try_from(half).map_err(|_| BAD)?,
        st.tcx_cfg.tcx_mdct_window,
    );
    if window.len() < half_length {
        return Err(CodecError::Malformed("core_acelp_tcx20_switching window"));
    }
    if sub(st.last_core, ACELP_CORE) == 0 {
        if tcx_offset < 0 {
            xn_buf[..half_length].fill(0);
        }
    } else {
        for i in 0..half_length {
            xn_buf[i] = mult_r(xn_buf[i], window[i].v.im);
        }
        for i in half_length..overlap_length {
            xn_buf[i] = mult_r(xn_buf[i], window[overlap_length - 1 - i].v.re);
        }
    }
    for i in 0..half_length {
        xn_buf[frame_length + i] = mult_r(xn_buf[frame_length + i], window[i].v.re);
    }
    for i in half_length..overlap_length {
        xn_buf[frame_length + i] = mult_r(
            xn_buf[frame_length + i],
            window[overlap_length - 1 - i].v.im,
        );
    }

    let mut x_e: i16 = 16;
    tcx_mdct(
        &xn_buf,
        &mut spectrum_long,
        &mut x_e,
        overlap,
        sub(l_frame, overlap),
        overlap,
    );
    let tmp16 = mult_r(shl(l_frame, 5), 29309); // L_frame / sqrt(2*NORM_MDCT_FACTOR); Q9
    for value in spectrum_long.iter_mut().take(frame_length) {
        *value = mpy_32_16_1(*value, tmp16);
    }
    x_e = add(x_e, 6);

    weight_a(input.a_q_tcx, &mut ap, st.gamma, M);

    lpc2mdct(
        &ap,
        M,
        &mut Lpc2MdctOutputs {
            mdct_gains: Some(&mut gainlpc),
            mdct_gains_exp: Some(&mut gainlpc_e),
            mdct_inv_gains: None,
            mdct_inv_gains_exp: None,
        },
    );

    mdct_shaping(&mut spectrum_long, l_frame, &gainlpc, &gainlpc_e);

    if st.narrow_band != 0 {
        let j = usize::try_from(mult(l_frame, 20480)).map_err(|_| BAD)?;
        spectrum_long[j..frame_length].fill(0);
    }

    let quads = usize::try_from(l_frame_4).map_err(|_| BAD)?;
    for (i, quad) in spectrum_long
        .as_chunks::<4>()
        .0
        .iter()
        .take(quads)
        .enumerate()
    {
        // normalization
        let mut s: i16 = 31;
        for &value in quad {
            let headroom = norm_l(value);
            if value != 0 {
                s = s.min(headroom);
            }
        }
        s = sub(s, 2); // 2 bits headroom

        // calc quadruple energy
        let mut ener = l_deposit_l(1);
        for &value in quad {
            let tmp16 = extract_h(l_shl(value, s));
            ener = l_mac(ener, tmp16, tmp16);
        }

        s = shl(sub(x_e, s), 1);

        let mut tmp32 = l_add(basop_util_log2(ener), l_shl(l_deposit_l(s), 25)); // log2, 6Q25
        tmp32 = l_shr(tmp32, 9); // 15Q16
        en[i] = l_add(tmp32, 0x2_FD5F); // 9.f * log2(10)/10 (15Q16)
    }

    let mut fac: i32 = 0x2A_854B; // 128.f * log2(10)/10 (15Q16)
    let mut offset = fac;

    for _ in 0..10 {
        fac = l_shr(fac, 1);
        offset = l_sub(offset, fac);
        let mut ener = l_deposit_l(0);

        let mut i = 0;
        while i < quads {
            for k in 0..4 {
                let tmp32 = l_sub(en[i + k], offset);
                if l_sub(tmp32, 0xFF20) > 0 {
                    // 3.f * log2(10)/10
                    ener = l_add(ener, tmp32);
                }
            }
            if l_sub(ener, target) > 0 {
                offset = l_add(offset, fac);
                break;
            }
            i += 4;
        }
    }

    if l_sub(offset, 0xA_A153) <= 0 {
        // 32.f * log2(10)/10
        offset = 0xFFD5_7AB5_u32 as i32; // -128.f * log2(10)/10
    }
    let offset_tcx = offset;

    let s = add(extract_h(offset), 1);
    offset = l_sub(offset & 0xFFFF, 0x1_0000);
    let mut ener = basop_util_inv_log2(l_shl(offset, 9));

    ener = mpy_32_16_1(mpy_32_16_1(ener, 0x78AE), get_inv_frame_len(l_frame)); // sqrt(2)/12 (Q18)
    let ener_e = sub(s, 9);

    let mut tcx_snr = l_deposit_l(0);
    let wspeech_at = st.wspeech_enc;
    let frame_total = usize::try_from(st.l_frame).map_err(|_| BAD)?;
    for i in (0..frame_total).step_by(L_SUBFR as usize) {
        let mut tmp32 = l_deposit_l(0);
        for j in 0..L_SUBFR as usize {
            let value = st.buf_wspeech_enc[wspeech_at + i + j];
            tmp32 = l_mac0(tmp32, value, value);
        }
        tmp32 = l_shr(basop_util_log2(tmp32), 9); // 15Q16
        tmp32 = l_add(
            tmp32,
            l_sub(
                0x1F_0000,
                l_shl(l_deposit_h(add(input.q_new, sub(input.shift, 1))), 1),
            ),
        ); // wspeech_enc scaling
        if l_sub(tmp32, 0xFFEC_1185_u32 as i32) < 0 {
            tmp32 = 0xFFEC_1185_u32 as i32; // log2(1e-6) in 15Q16
        }
        tcx_snr = l_add(tcx_snr, tmp32);
    }
    tcx_snr = mpy_32_16_1(tcx_snr, div_s(L_SUBFR, st.l_frame));
    tcx_snr = l_sub(
        tcx_snr,
        l_shr(basop_util_log2(mpy_32_16_1(ener, L_SUBFR)), 9),
    );
    tcx_snr = l_sub(tcx_snr, l_deposit_h(add(ener_e, 15)));
    tcx_snr = l_shl(mpy_32_16_1(tcx_snr, 0x6054), 2); // 10/log2(10) (2Q13)

    // 7Q8
    let snr_tcx = round_word(l_shl(tcx_snr, 8));
    Ok((snr_tcx, offset_tcx))
}

/// The ACELP SNR (Q8, `snr_acelp`) of the frame.
fn estimate_acelp_snr(st: &mut EncoderState, input: &SnrInput<'_>) -> Result<i16, CodecError> {
    const BAD: CodecError = CodecError::Malformed("core_acelp_tcx20_switching pitch lag");
    // snr_acelp = 1/nSubFrames + sum( 10*log10( signal / (noise*0.055) )
    // snr_acelp = sum( (log2(signal) - log2(noise)) * 10/log2(10) )/nSubFrames - 10*log10(0.055)
    let mut tmp32 = l_deposit_l(0);
    let mut i2: i16 = 0;
    let wspeech_at = st.wspeech_enc;
    let frame_total = usize::try_from(st.l_frame).map_err(|_| BAD)?;
    for i in (0..frame_total).step_by(L_SUBFR as usize) {
        let t0 = if l_sub(st.sr_core, 16000) == 0 {
            let at = usize::try_from(mult_r(i2, 26214)).map_err(|_| BAD)?;
            let pitch = *input.pitch_fr.get(at).ok_or(BAD)?;
            shr(add(add(pitch, shr(pitch, 2)), 1 << 5), 6)
        } else {
            let at = usize::try_from(i2).map_err(|_| BAD)?;
            shr(add(*input.pitch_fr.get(at).ok_or(BAD)?, 1 << 5), 6)
        };
        let lag = usize::try_from(t0).map_err(|_| BAD)?;
        if wspeech_at + i < lag {
            return Err(BAD);
        }

        let gain = get_gain(
            &st.buf_wspeech_enc[wspeech_at + i..],
            &st.buf_wspeech_enc[wspeech_at + i - lag..],
            L_SUBFR,
            &mut st.stl,
        );

        let mut signal = l_deposit_l(1);
        let mut noise = l_deposit_l(1);
        for j in 0..L_SUBFR as usize {
            let value = st.buf_wspeech_enc[wspeech_at + i + j];
            signal = l_mac0(signal, value, value);

            let delayed = st.buf_wspeech_enc[wspeech_at + i + j - lag];
            let mut tmp16 = round_word(l_shl(mpy_32_16_r(gain, delayed), 15));
            tmp16 = sub(value, tmp16);
            noise = l_mac0(noise, tmp16, tmp16);
        }
        // Assume always 4 sub frames.
        tmp32 = l_add(
            tmp32,
            mpy_32_16_1(
                l_sub(basop_util_log2(signal), basop_util_log2(noise)),
                12330, // 3.0102999566398119521373889472449 Q12
            ),
        );
        i2 = add(i2, 1);
    }

    if sub(st.l_frame, L_FRAME16K) == 0 {
        tmp32 = mpy_32_16_1(tmp32, 26214); // L_FRAME/L_FRAME16k
    }

    let mut offset: i32 = -211_332_072; // 10*log10(0.055f) Q24
    if l_sub(st.sr_core, 16000) == 0 {
        offset = -173_847_554; // 10*log10(0.092f) Q24
    }
    if l_sub(st.sr_core, 12800) == 0 {
        offset = -206_216_813; // 10*log10(0.059f) Q24
    }
    if st.narrow_band != 0 {
        offset = -138_228_949; // 10*log10(0.15f) Q24
    }

    tmp32 = l_sub(tmp32, offset);
    Ok(round_word(tmp32)) // 7Q8
}

/// The switching decision proper: estimates both SNRs, applies the hysteresis rules and sets
/// `st.core` and `st.acelp_frames_count`.
pub(super) fn decide_core(st: &mut EncoderState, input: &SnrInput<'_>) -> Result<(), CodecError> {
    let (snr_tcx, offset_tcx) = estimate_tcx_snr(st, input)?;
    let snr_acelp = estimate_acelp_snr(st, input)?;

    let flatness_sum = add(st.prev_temp_flatness, input.curr_flatness);
    let mut dsnr: i16 = 0;
    // hysteresis for very small SNR differences between ACELP and TCX

    // try to use TCX instead of ACELP on temporally stationary frames
    if sub(snr_acelp, snr_tcx) > 0
        && sub(snr_acelp, add(snr_tcx, 512)) < 0
        && (sub(flatness_sum, 416) < 0
            || sub(input.stab_fac, 0x7fff) == 0
            || (l_sub(st.sr_core, 12800) == 0
                && sub(input.sp_aud_decision0, 1) == 0
                && sub(flatness_sum, 2560) < 0))
        && sub(st.acelp_frames_count, 6) <= 0
    {
        dsnr = -512;
    }

    // try to use ACELP instead of TCX on transient and "buzzy" frames
    if sub(snr_acelp, snr_tcx) < 0
        && sub(snr_acelp, sub(snr_tcx, 512)) > 0
        && sub(flatness_sum, 416) > 0
        && sub(st.acelp_frames_count, 6) >= 0
    {
        dsnr = 512;
    }

    let mut mean_voicing: i16 = 0;
    for &voicing in input.voicing_fr.iter().take(4) {
        mean_voicing = add(mean_voicing, shr(voicing, 2)); // mean of voicing_fr in Q15
    }

    if l_sub(st.sr_core, 12800) == 0
        && offset_tcx < 0x18_950F
        && sub(input.non_sta_x, 1280) > 0
        && i32::from(snr_acelp) >= i32::from(snr_tcx) - 1024
        && sub(st.acelp_frames_count, 1) >= 0
        && ((sub(st.lps, st.lpm) > 0 && sub(mean_voicing, 9830) >= 0)
            || (sub(st.acelp_frames_count, 6) >= 0 && i32::from(st.lps) > i32::from(st.lpm) - 768))
        && input.sp_aud_decision0 == 0
        && input.vad_flag != 0
    {
        // Fine tuned across various databases based on various metrics to detect TCX frames in
        // speech.
        dsnr = 1024;
    }

    if st.flag_noisy_speech_snr != 0 {
        if input.vad_flag != 0 || st.opt_dtx_on != 0 {
            dsnr = add(dsnr, 512);
        } else {
            dsnr = sub(dsnr, 512);
        }
    }

    if l_sub(st.sr_core, 12800) == 0
        && (sub(input.non_sta_x, 512) < 0
            || (st.flag_noisy_speech_snr == 0
                && sub(input.vad_flag, 1) == 0
                && offset_tcx == 0xFFD5_7AB5_u32 as i32
                && sub(st.acelp_frames_count, 6) >= 0))
        && (st.last_core == ACELP_CORE || st.last_core == TCX_20_CORE)
    {
        st.core = st.last_core;
    } else if sub(add(snr_acelp, dsnr), snr_tcx) > 0 {
        st.core = ACELP_CORE;
        st.acelp_frames_count = (32767 - 1).min(add(st.acelp_frames_count, 1));
    } else {
        st.core = TCX_20_CORE;
        st.acelp_frames_count = 0;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(sr_core: i32, l_frame: i16) -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.sr_core = sr_core;
        st.l_frame = l_frame;
        st.wspeech_enc = 200;
        st
    }

    fn input<'a>(pitch_fr: &'a [i16], voicing_fr: &'a [i16], a_q_tcx: &'a [i16]) -> SnrInput<'a> {
        SnrInput {
            vad_flag: 1,
            sp_aud_decision0: 0,
            non_sta_x: 0,
            pitch_fr,
            voicing_fr,
            curr_flatness: 0,
            a_q_tcx,
            stab_fac: 0,
            q_new: 0,
            shift: 0,
        }
    }

    /// A periodic weighted speech predicts itself one pitch period back: the ACELP SNR of a
    /// perfectly periodic frame is far above that of a frame of pseudo-random samples.
    #[test]
    fn the_acelp_snr_rises_with_the_periodicity_of_the_weighted_speech() {
        let pitch_fr = [80 << 6; 4];
        let a_q_tcx = [0i16; 6 * (M as usize + 1)];
        let mut periodic = state(12800, 256);
        let mut noisy = state(12800, 256);
        let mut seed: u32 = 12345;
        for n in 0..400usize {
            periodic.buf_wspeech_enc[100 + n] =
                [1000, -500, 2500, 300, -1800][n % 5] + (n % 80) as i16 * 30;
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            noisy.buf_wspeech_enc[100 + n] = ((seed >> 16) as i16) / 4;
        }
        let snr_input = input(&pitch_fr, &[0; 4], &a_q_tcx);
        let periodic_snr = estimate_acelp_snr(&mut periodic, &snr_input).expect("snr");
        let noisy_snr = estimate_acelp_snr(&mut noisy, &snr_input).expect("snr");
        assert!(periodic_snr > noisy_snr + 512, "{periodic_snr} {noisy_snr}");
    }

    #[test]
    fn a_pitch_lag_list_that_is_too_short_is_malformed_not_a_panic() {
        let a_q_tcx = [0i16; 6 * (M as usize + 1)];
        let mut st = state(12800, 256);
        let snr_input = input(&[80 << 6; 2], &[0; 4], &a_q_tcx);
        assert!(matches!(
            estimate_acelp_snr(&mut st, &snr_input),
            Err(CodecError::Malformed(_))
        ));
    }

    #[test]
    fn a_speech_buffer_that_is_too_short_is_malformed_not_a_panic() {
        let a_q_tcx = [0i16; 6 * (M as usize + 1)];
        let mut st = state(12800, 256);
        st.tcx_cfg.tcx_mdct_window_delay = 128;
        // `speech_ltp` is 0: the reference would read before the buffer
        let snr_input = input(&[80 << 6; 4], &[0; 4], &a_q_tcx);
        assert!(matches!(
            decide_core(&mut st, &snr_input),
            Err(CodecError::Malformed(_))
        ));
    }

    #[test]
    fn a_state_without_a_window_table_is_malformed_not_a_panic() {
        let a_q_tcx = [0i16; 6 * (M as usize + 1)];
        let mut st = state(12800, 256);
        st.tcx_cfg.tcx_mdct_window_delay = 128;
        // the speech the reference reads is in range, only the window table is missing
        st.speech_ltp = 200;
        let snr_input = input(&[80 << 6; 4], &[0; 4], &a_q_tcx);
        assert!(matches!(
            decide_core(&mut st, &snr_input),
            Err(CodecError::Malformed(_))
        ));
        // nothing was decided
        assert_eq!(st.acelp_frames_count, 0);
    }
}
