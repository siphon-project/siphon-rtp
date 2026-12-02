//! TS 26.442 `lib_enc/acelp_core_switch_enc_fx.c`: the ACELP core in the ACELP -> HQ switching
//! frame (TS 26.445 §5.2.6.3): the first two subframes of the HQ frame are coded once more by the
//! ACELP generic coder, from the memories of the last ACELP frame, so the decoder can start its
//! HQ synthesis from a warmed-up filter, and the bandwidth extension of the switching frame
//! ([`bwe_switch`]) is coded alongside.

pub mod bwe_switch;

use crate::evs::cnst::{
    ACELP_14K80, ACELP_22K60, ACELP_24K40, ACELP_8K00, GAMMA1, GAMMA16K, GENERIC,
    IND_CORE_SWITCHING_CELP_SUBFRAME, IND_LP_FILT_SELECT, IND_UNUSED, L_EXC, L_EXC_MEM, L_FRAME,
    L_FRAME16K, L_INTERPOL2, L_SUBFR, M, MODE1, NORMAL_OPERATION, PIT16K_MAX, PIT16K_MIN, PIT_MAX,
    PIT_MIN, PIT_UP_SAMP, PREEMPH_FAC_16K, TAG_ACELP_SUBFR_LOOP_START, TILT_FAC_FX, TRANSITION,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::est_tilt::est_tilt2;
use crate::evs::com::pred_lt4::pred_lt4;
use crate::evs::com::residu::calc_residu;
use crate::evs::com::tools::{copy, copy_scale_sig, scale_sig};
use crate::evs::com::weight_a::weight_a;
use crate::evs::enc::find_tar::find_targets;
use crate::evs::enc::gain_enc::gain_enc_mless;
use crate::evs::enc::gp_clip::{gp_clip, gp_clip_test_gain_pit};
use crate::evs::enc::inov_enc::inov_encode;
use crate::evs::enc::lp_exc_e::lp_filt_exc_enc;
use crate::evs::enc::pit_enc::pit_encode;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{INNER_FRAME_TBL, PITCH_INTER4_2};
use crate::itu::basic_ops::{add, l_mac, l_mult, l_shl, round_word, shr, sub};

use bwe_switch::bwe_switch_enc;

/// `acelp_core_switch_enc_fx`: encode the switching frame's ACELP part. `inp12k8` and `inp16k`
/// are the input signal at 12.8 kHz and 16 kHz (`inp12k8_at` / `inp16k_at` the index of the
/// reference's pointer into each, `M` samples of history before it being read), `t_op_orig` the
/// open-loop pitch (two values), `voicing` the open-loop pitch gains, `a` the unquantised `A(z)`
/// of the subframes. The reference's `mem` argument is always the encoder's own `LPDmem`, used
/// through `st`.
#[allow(clippy::too_many_arguments)]
pub fn acelp_core_switch_enc(
    st: &mut EncoderState,
    inp12k8: &[i16],
    inp12k8_at: usize,
    inp16k: &[i16],
    inp16k_at: usize,
    t_op_orig: &[i16],
    voicing: &[i16],
    a: &[i16],
    shift: i16,
    q_new: i16,
) {
    let mut old_exc = [0i16; L_EXC as usize];
    let exc_at = L_EXC_MEM as usize; // the excitation in the current frame
    let mut aq = [0i16; 2 * (M as usize + 1)];

    // initializations
    old_exc[..L_EXC_MEM as usize].copy_from_slice(&st.lp_dmem.old_exc);
    aq[..M as usize + 1].copy_from_slice(&st.old_aq_12_8);
    aq[M as usize + 1..].copy_from_slice(&st.old_aq_12_8);
    let mut t_op = [t_op_orig[0], t_op_orig[1]];

    // set switching frame bit-rate
    let (inp, inp_at, cbrate): (&[i16], usize, i32) = if sub(st.last_l_frame, L_FRAME) == 0 {
        // ACELP@12k8 core
        let cbrate = if st.core_brate > i32::from(ACELP_24K40) {
            i32::from(ACELP_24K40)
        } else {
            st.core_brate
        };
        (inp12k8, inp12k8_at, cbrate)
    } else {
        // ACELP@16k core
        let cbrate = if st.core_brate <= i32::from(ACELP_8K00) {
            i32::from(ACELP_8K00)
        } else if st.core_brate <= i32::from(ACELP_14K80) {
            i32::from(ACELP_14K80)
        } else {
            st.core_brate.min(i32::from(ACELP_22K60))
        };
        (inp16k, inp16k_at, cbrate)
    };

    if sub(st.last_l_frame, L_FRAME) != 0 {
        for value in &mut t_op {
            *value = shr(add(round_word(l_shl(l_mult(20480, *value), 2)), 1), 1);
        }
    }

    // Excitation encoding
    let last_l_frame = st.last_l_frame;
    encod_gen_voic_core_switch(
        st,
        last_l_frame,
        inp,
        inp_at,
        &aq,
        a,
        GENERIC,
        &t_op,
        voicing,
        &mut old_exc,
        exc_at,
        cbrate,
        shift,
        q_new,
    );

    // bit-stream: modify the layer of sub frame CELP
    move_celp_indices(st);

    // BWE encoding
    let inner_frame = usize::try_from(st.bwidth)
        .ok()
        .and_then(|bwidth| INNER_FRAME_TBL.get(bwidth))
        .copied()
        .unwrap_or(0);
    if !((sub(st.last_l_frame, L_FRAME16K) == 0 && sub(inner_frame, L_FRAME16K) == 0)
        || sub(inner_frame, crate::evs::cnst::L_FRAME8K) == 0)
    {
        bwe_switch_enc(st);
    }
}

/// The 20 indices of the ACELP subframe loop move to the core-switching slots, and the loop's own
/// slots are marked empty.
fn move_celp_indices(st: &mut EncoderState) {
    for i in 0..20usize {
        let (value, nb_bits) = {
            let source = &st.ind_list[TAG_ACELP_SUBFR_LOOP_START as usize + i];
            (source.value, source.nb_bits)
        };
        let target = &mut st.ind_list[IND_CORE_SWITCHING_CELP_SUBFRAME as usize + i];
        target.value = value;
        target.nb_bits = nb_bits;
        st.ind_list[TAG_ACELP_SUBFR_LOOP_START as usize + i].nb_bits = -1;
    }
}

/// `encod_gen_voic_core_switch_fx`: encode the excitation of the switching frame's first two
/// subframes: the first with the full ACELP generic coder (the second reuses its pitch and gain
/// on the long-term prediction only). `exc` (from `exc_at`, history before it being read) is the
/// current excitation, `core_bitrate` the switching frame's bit rate.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn encod_gen_voic_core_switch(
    st: &mut EncoderState,
    l_frame: i16,
    inp: &[i16],
    inp_at: usize,
    aq: &[i16],
    a: &[i16],
    coder_type: i16,
    t_op: &[i16],
    voicing: &[i16],
    exc: &mut [i16],
    exc_at: usize,
    core_bitrate: i32,
    shift: i16,
    q_new: i16,
) {
    let mut res = [0i16; L_SUBFR as usize];
    let mut ap = [0i16; M as usize + 1];
    let mut xn = [0i16; L_SUBFR as usize];
    let mut xn2 = [0i16; L_SUBFR as usize];
    let mut cn = [0i16; L_SUBFR as usize];
    let mut h1 = [0i16; L_SUBFR as usize + M as usize + 1];
    let mut h2 = [0i16; L_SUBFR as usize + M as usize + 1];
    let mut code = [0i16; L_SUBFR as usize];
    let mut y1 = [0i16; L_SUBFR as usize];
    let mut y2 = [0i16; L_SUBFR as usize];
    let mut gain_pit: i16 = 0;
    let mut voice_fac: i16 = 0;
    let mut gain_code: i32 = 0;
    let mut gain_inov: i16 = 0;
    let (mut t0, mut t0_frac): (i16, i16) = (0, 0);
    let mut g_corr = [0i16; 10];
    let mut unbits: i16 = 0;
    let mut norm_gain_code: i32 = 0;
    let mut pitch_limit_flag: i16 = 0;
    let mut lp_flag: i16 = 0;

    let shift_wsp = add(q_new, shift);

    let (mut t0_max, mut t0_min) = if sub(l_frame, L_FRAME) == 0 {
        (PIT_MAX, PIT_MIN)
    } else {
        // L_frame == L_FRAME16k
        (PIT16K_MAX, PIT16K_MIN)
    };

    // Calculation of LP residual (filtering through A[z] filter). The reference sets
    // `L_frame_fx` to `L_SUBFR` around the call, which here is the length passed.
    calc_residu(
        inp,
        inp_at,
        &mut res,
        aq,
        L_SUBFR,
        st.opt_dtx_on,
        &mut st.burst_ho_cnt,
        st.bwidth,
        st.cng_mode,
        0,
        0,
    );
    st.burst_ho_cnt = 0;

    // ACELP subframe loop
    copy(&res, &mut exc[exc_at..], L_SUBFR);

    let preemph_fac = if sub(l_frame, L_FRAME16K) == 0 {
        // Bandwidth expansion of A(z) filter coefficients
        weight_a(a, &mut ap, GAMMA16K, M);
        PREEMPH_FAC_16K
    } else {
        weight_a(a, &mut ap, GAMMA1, M);
        TILT_FAC_FX
    };
    find_targets(
        inp,
        inp_at,
        &st.lp_dmem.mem_syn,
        0,
        &mut st.lp_dmem.mem_w0,
        aq,
        &res,
        L_SUBFR,
        &ap,
        preemph_fac,
        &mut xn,
        Some(&mut cn),
        &mut h1,
    );

    copy_scale_sig(&h1, &mut h2, L_SUBFR, -2);
    scale_sig(&mut h1, L_SUBFR, add(1, shift)); // set h1[] in Q14 with scaling for convolution
    scale_sig(&mut xn, L_SUBFR, shift); // scaling of xn[] to limit dynamic at 12 bits

    // Close-loop pitch search and quantization, adaptive exc. construction
    let pitch = pit_encode(
        st,
        core_bitrate,
        0,
        l_frame,
        coder_type,
        &mut pitch_limit_flag,
        0,
        exc,
        exc_at,
        L_SUBFR,
        t_op,
        &mut t0_min,
        &mut t0_max,
        &mut t0,
        &mut t0_frac,
        &h1,
        &xn,
    );

    // Find adaptive exitation
    pred_lt4(
        exc,
        exc_at,
        t0,
        t0_frac,
        L_SUBFR + 1,
        &PITCH_INTER4_2,
        L_INTERPOL2,
        PIT_UP_SAMP,
    );

    // Gain clipping test to avoid unstable synthesis on frame erasure or in case of floating point
    // encoder & fixed p. decoder
    let clip_gain = gp_clip(
        core_bitrate,
        voicing,
        0,
        coder_type,
        &xn,
        &mut st.clip_var,
        sub(shift_wsp, 1),
    );

    // LP filtering of the adaptive excitation, codebook target computation
    let lp_select = lp_filt_exc_enc(
        MODE1,
        core_bitrate,
        0,
        coder_type,
        0,
        exc,
        exc_at,
        &h1,
        &xn,
        &mut y1,
        &mut xn2,
        L_SUBFR,
        l_frame,
        &mut g_corr,
        clip_gain,
        &mut gain_pit,
        &mut lp_flag,
    );
    if sub(lp_flag, NORMAL_OPERATION) == 0 {
        push_indice(st, IND_LP_FILT_SELECT, lp_select as u16, 1);
    }

    // Innovation encoding
    let last_l_frame = st.last_l_frame;
    let bwidth = st.bwidth;
    let tilt_code = st.lp_dmem.tilt_code;
    inov_encode(
        st,
        core_bitrate,
        0,
        l_frame,
        last_l_frame,
        coder_type,
        bwidth,
        0,
        0,
        -1,
        aq,
        gain_pit,
        &mut cn,
        &exc[exc_at..],
        &mut h2,
        tilt_code,
        pitch,
        &xn2,
        &mut code,
        &mut y2,
        &mut unbits,
        shift,
    );

    // Gain encoding
    let es_pred = st.old_es_pred;
    let gain_coder_type = if sub(l_frame, L_FRAME) == 0 {
        TRANSITION
    } else {
        coder_type
    };
    gain_enc_mless(
        st,
        core_bitrate,
        l_frame,
        gain_coder_type,
        0,
        -1,
        &xn,
        &y1,
        shift_wsp,
        &y2,
        &code,
        es_pred,
        &mut gain_pit,
        &mut gain_code,
        &mut gain_inov,
        &mut norm_gain_code,
        &g_corr,
        clip_gain,
    );

    gp_clip_test_gain_pit(core_bitrate, gain_pit, &mut st.clip_var);

    let l_gcode = l_shl(gain_code, q_new); // scaled gain_code with Qnew -> Q16
    let gcode16 = round_word(l_gcode);

    // the reference passes `gain_code` here, not the scaled `Lgcode`
    st.lp_dmem.tilt_code = est_tilt2(
        &exc[exc_at..],
        gain_pit,
        &code,
        gain_code,
        &mut voice_fac,
        shift,
    );

    // Construct adaptive part of the excitation
    for i in 0..L_SUBFR as usize {
        // code in Q9, gain_pit in Q14
        let mut l_tmp = l_mult(gcode16, code[i]);
        l_tmp = l_shl(l_tmp, 5);
        l_tmp = l_mac(l_tmp, exc[exc_at + i], gain_pit);
        l_tmp = l_shl(l_tmp, 1); // saturation can occur here
        exc[exc_at + i] = round_word(l_tmp);
    }

    // write reserved bits
    if unbits != 0 {
        push_indice(st, IND_UNUSED, 0, unbits);
    }

    // long term prediction on the 2nd sub frame
    pred_lt4(
        exc,
        exc_at + L_SUBFR as usize,
        t0,
        t0_frac,
        L_SUBFR + 1,
        &PITCH_INTER4_2,
        L_INTERPOL2,
        PIT_UP_SAMP,
    );

    for i in L_SUBFR as usize..2 * L_SUBFR as usize {
        exc[exc_at + i] = round_word(l_shl(l_mult(exc[exc_at + i], gain_pit), 1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_celp_indices_move_to_the_core_switching_slots() {
        let mut st = Box::new(EncoderState::zeroed());
        for i in 0..20usize {
            st.ind_list[TAG_ACELP_SUBFR_LOOP_START as usize + i].value = i as u16 + 1;
            st.ind_list[TAG_ACELP_SUBFR_LOOP_START as usize + i].nb_bits = 3;
        }
        move_celp_indices(&mut st);
        for i in 0..20usize {
            let moved = &st.ind_list[IND_CORE_SWITCHING_CELP_SUBFRAME as usize + i];
            assert_eq!((moved.value, moved.nb_bits), (i as u16 + 1, 3));
            assert_eq!(
                st.ind_list[TAG_ACELP_SUBFR_LOOP_START as usize + i].nb_bits,
                -1
            );
        }
    }
}
