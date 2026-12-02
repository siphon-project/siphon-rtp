//! `bwe_switch_enc_fx` and `dotprod_satcont` (static in `lib_enc/acelp_core_switch_enc_fx.c`):
//! the bandwidth extension of the ACELP -> HQ switching frame. The delay between the ACELP
//! synthesis' high band and the input's is searched on a gap of `SWITCH_GAP_LENGTH_NS` and
//! written with the gain that matches their energies (TS 26.445 §5.2.6.3).

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    AUDIODELAYBITS, DELTAOFFIRSTGAIN_FX, FRAME_SIZE_NS, IND_CORE_SWITCHING_AUDIO_DELAY,
    IND_CORE_SWITCHING_AUDIO_GAIN, L_FILT48K, L_FRAME, L_FRAME48K, MINVALUEOFFIRSTGAIN_FX,
    N16_CORE_SW, NOOFGAINBITS1, SWITCH_GAP_LENGTH_NS, SWITCH_MAX_GAP, SWITCH_OVERLAP_8K,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::math_op::{i_mult2, isqrt};
use crate::evs::com::tools::{fir, usquant};
use crate::evs::enc::state::EncoderState;
use crate::evs::macros::{ns2sa, ns2sa_fx2};
use crate::evs::rom::{
    HP12800_16000_FX, HP12800_32000_FX, HP12800_48000_FX, HP16000_32000_FX, HP16000_48000_FX,
};
use crate::itu::basic_ops::{
    add, div_s, extract_h, extract_l, l_add, l_mult, l_negate, l_shl, l_shr, l_sub, round_word,
    shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0};

/// `dotprod_satcont`: the dot product of `x` and `y` over every `delta`-th of `len` samples,
/// as a normalised 16-bit value (returned) and its exponent `qo` (`Q(qx + qy - shift + q - 16)`).
/// The inputs are shifted down by 2 bits until the accumulation no longer saturates.
///
/// The reference's global `Overflow` is cleared before each accumulation and read right after it.
/// Only `L_mac0` sits between the two (its `L_mult0` product of two 16-bit values cannot
/// saturate), so `Overflow` is set exactly when one of the `L_add` steps saturates, which is
/// tracked here by comparing every step with the same sum done wide.
///
/// A slice shorter than `len` (the reference reads past the end of its stack buffer, a case its
/// callers never produce) reads as zeros.
pub fn dotprod_satcont(
    x: &[i16],
    y: &[i16],
    qx: i16,
    qy: i16,
    qo: &mut i16,
    len: i16,
    delta: i16,
) -> i16 {
    let mut tmp_tabx = [0i16; L_FRAME48K as usize];
    let mut tmp_taby = [0i16; L_FRAME48K as usize];
    let len = usize::try_from(len).unwrap_or(0).min(L_FRAME48K as usize);
    let step = usize::try_from(delta).unwrap_or(1).max(1);
    let available = x.len().min(len);
    tmp_tabx[..available].copy_from_slice(&x[..available]);
    let available = y.len().min(len);
    tmp_taby[..available].copy_from_slice(&y[..available]);
    let mut shift: i16 = 0;
    let mut l_tmp;
    loop {
        l_tmp = 0i32;
        let mut overflow = false; // Overflow = 0
        for i in (0..len).step_by(step) {
            // Q(qx+qy-shift)
            let wide = i64::from(l_tmp) + i64::from(l_mult0(tmp_tabx[i], tmp_taby[i]));
            l_tmp = l_mac0(l_tmp, tmp_tabx[i], tmp_taby[i]);
            overflow |= i64::from(l_tmp) != wide;
        }

        if overflow {
            for i in (0..len).step_by(step) {
                tmp_tabx[i] = shr(tmp_tabx[i], 2);
                tmp_taby[i] = shr(tmp_taby[i], 2);
            }
            shift = add(shift, 4);
        }
        if !overflow {
            break;
        }
    }

    let mut q = crate::itu::basic_ops::norm_l(l_tmp);
    l_tmp = l_shl(l_tmp, q); // Q(qx+qy-shift+q)
    let ener = extract_h(l_tmp); // Q(qx+qy-shift+q-16)
    q = add(q, add(qx, qy));
    *qo = sub(q, add(shift, 16));

    ener
}

/// `bwe_switch_enc_fx`: encode the bandwidth extension of the ACELP -> HQ switching frame: the
/// delay (`IND_CORE_SWITCHING_AUDIO_DELAY`) that best aligns the high-passed input with the
/// high-passed synthesis around the gap, and the gain (`IND_CORE_SWITCHING_AUDIO_GAIN`) that
/// matches their energies. The input is the state's `old_input_signal_fx`.
#[allow(clippy::too_many_lines)]
pub(super) fn bwe_switch_enc(st: &mut EncoderState) {
    let mut tmp_mem = [0i16; 2 * L_FILT48K as usize];
    let mut tmp_mem2 = [0i16; 2 * L_FILT48K as usize];
    let mut hb_synth_tmp = [0i16; 480];
    let mut synth_subfr_bwe = [0i16; SWITCH_MAX_GAP as usize];
    let mut q_tmp1: i16 = 0;
    let mut q_tmp2: i16 = 0;

    let l = ns2sa_fx2(st.input_fs, FRAME_SIZE_NS);

    // set multiplication factor according to the sampling rate
    let mut tmp = extract_l(l_shr(st.input_fs, 14));
    let delta = add(tmp, 1);
    let fs_khz = shl(delta, 4);
    tmp = add(
        tmp,
        i_mult2(3, i16::from(sub(st.last_l_frame, L_FRAME) != 0)),
    );
    // `fpointers_tab`: the first three for an ACELP@12k8 last frame, the others for ACELP@16k
    let hp_filter: &[i16] = match tmp {
        0 => &HP12800_16000_FX,
        1 => &HP12800_32000_FX,
        2 => &HP12800_48000_FX,
        3 | 5 => &HP16000_48000_FX,
        _ => &HP16000_32000_FX,
    };
    let mut fdelay = i_mult2(16, delta);
    if sub(st.last_l_frame, L_FRAME) == 0 {
        fdelay = i_mult2(20, delta);
    }

    let n = i_mult2(N16_CORE_SW, delta);

    let loverlapp = i_mult2(delta, SWITCH_OVERLAP_8K * 2);
    let gapsize = i_mult2(delta, ns2sa(16000, SWITCH_GAP_LENGTH_NS));

    let mut shift = sub(add(add(shr(l, 1), n), loverlapp), gapsize);
    let new_speech = &st.input_buff[st.old_input_signal..];
    let at = |index: i16| usize::try_from(index).unwrap_or(0);
    let take = add(gapsize, fdelay);
    synth_subfr_bwe[..at(take)].copy_from_slice(&new_speech[at(shift)..at(shift) + at(take)]);
    tmp_mem[..at(fdelay)]
        .copy_from_slice(&new_speech[at(sub(shift, fdelay))..at(sub(shift, fdelay)) + at(fdelay)]);

    tmp = add(gapsize, fdelay);
    // fir_fx filters in place here: the reference's fir_fx reads its input into a local buffer first
    let input = synth_subfr_bwe;
    fir(
        &input,
        hp_filter,
        &mut synth_subfr_bwe,
        &mut tmp_mem,
        tmp,
        fdelay,
        1,
        0,
    );
    // Copy( synth_subfr_bwe + (fdelay >> 1), synth_subfr_bwe, gapsize - (fdelay >> 1) ): overlapping
    // forward copy
    let skip = at(shr(fdelay, 1));
    let count = at(sub(gapsize, shr(fdelay, 1)));
    synth_subfr_bwe.copy_within(skip..skip + count, 0);

    tmp = i_mult2(fs_khz, 10);
    fir(
        new_speech,
        hp_filter,
        &mut hb_synth_tmp,
        &mut tmp_mem2,
        tmp,
        fdelay,
        1,
        0,
    );

    let mut min_sq_cross: i32 = l_negate(1);
    let mut qsq: i16 = 0;
    let mut min_corr: i16 = 0;
    let mut qmc: i16 = 0;
    let mut d1m: i16 = 0;

    let mut maxd1 = sub(tmp, add(gapsize, fdelay));

    if sub(delta, 2) == 0 {
        maxd1 = shr(maxd1, 1);
    } else if sub(delta, 3) == 0 {
        maxd1 = extract_h(l_mult(maxd1, 10923));
    }

    // find delay
    let mut ptmp = at(fdelay);
    let mut k: i16 = 0;
    while k < maxd1 {
        let acc_a = dotprod_satcont(
            &hb_synth_tmp[ptmp..],
            &hb_synth_tmp[ptmp..],
            0,
            0,
            &mut q_tmp1,
            gapsize,
            delta,
        );
        let acc_b = dotprod_satcont(
            &hb_synth_tmp[ptmp..],
            &synth_subfr_bwe,
            0,
            0,
            &mut q_tmp2,
            gapsize,
            delta,
        );
        ptmp += at(delta);
        let l_tmp1 = l_mult0(acc_b, acc_b); // 2*q_tmp2
        let mut l_tmp2 = mult_32_16(l_tmp1, min_corr); // 2*q_tmp2+Qmc-15
        let mut l_tmp3 = mult_32_16(min_sq_cross, acc_a); // Qsq+q_tmp1-15
        shift = (add(shl(q_tmp2, 1), qmc)).min(add(q_tmp1, qsq));
        l_tmp2 = l_shr(l_tmp2, sub(add(shl(q_tmp2, 1), qmc), shift));
        l_tmp3 = l_shr(l_tmp3, sub(add(q_tmp1, qsq), shift));

        if l_sub(l_tmp2, l_tmp3) >= 0 {
            d1m = k;
            min_corr = acc_a;
            qmc = q_tmp1;
            min_sq_cross = l_add(l_tmp1, 0);
            qsq = shl(q_tmp2, 1);
        }
        k = add(k, 1);
    }

    push_indice(
        st,
        IND_CORE_SWITCHING_AUDIO_DELAY,
        d1m as u16,
        AUDIODELAYBITS,
    );

    tmp = add(i_mult2(d1m, delta), fdelay);
    let ptmp = at(tmp);
    let mut e1 = dotprod_satcont(
        &synth_subfr_bwe,
        &synth_subfr_bwe,
        0,
        0,
        &mut q_tmp1,
        gapsize,
        1,
    );
    let mut e2 = dotprod_satcont(
        &hb_synth_tmp[ptmp..],
        &hb_synth_tmp[ptmp..],
        0,
        0,
        &mut q_tmp2,
        gapsize,
        1,
    );

    if e1 == 0 {
        e1 = shl(1, 14);
        q_tmp1 = 14;
    }
    if e2 == 0 {
        e2 = shl(1, 14);
        q_tmp2 = 14;
    }

    tmp = div_s(shl(1, 14), e1); // Q(29-q_tmp1)
    let mut l_tmp1 = l_mult(tmp, e2); // 30-q_tmp1+q_tmp2
    q_tmp2 = sub(q_tmp1, q_tmp2); // 30-q_tmp2
    l_tmp1 = l_shl(l_tmp1, sub(q_tmp2, 24));
    let gain = round_word(isqrt(l_tmp1)); // Q12

    let mut gain_quantised: i16 = 0;
    let ind1 = usquant(
        gain,
        &mut gain_quantised,
        shr(MINVALUEOFFIRSTGAIN_FX, 1),
        shr(DELTAOFFIRSTGAIN_FX, 4),
        1 << NOOFGAINBITS1,
    );
    push_indice(
        st,
        IND_CORE_SWITCHING_AUDIO_GAIN,
        ind1 as u16,
        NOOFGAINBITS1,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dot_product_that_saturates_is_shifted_down_until_it_fits() {
        // 20 * 32767^2 does not fit in 31 bits; the inputs are shifted by 2 bits per round
        let x = [32767i16; 20];
        let mut q = 0;
        let energy = dotprod_satcont(&x, &x, 0, 0, &mut q, 20, 1);
        let mut shifted = 0i16;
        let mut sum;
        loop {
            sum = 0i64;
            for _ in 0..20 {
                let value = i64::from(32767i16 >> (2 * (shifted / 4)));
                sum += value * value;
            }
            if sum <= i64::from(i32::MAX) {
                break;
            }
            shifted += 4;
        }
        assert!(shifted > 0);
        let lead = (sum as i32).leading_zeros() as i16 - 1;
        assert_eq!(energy, (((sum as i32) << lead) >> 16) as i16);
        assert_eq!(q, lead - (shifted + 16));
    }

    #[test]
    fn a_dot_product_that_fits_is_not_shifted() {
        let x = [100i16, -200, 300, 0];
        let y = [3i16, 4, 5, 6];
        let mut q = 0;
        let energy = dotprod_satcont(&x, &y, 2, 3, &mut q, 4, 1);
        let sum: i32 = 300 - 800 + 1500;
        let lead = sum.leading_zeros() as i16 - 1;
        assert_eq!(energy, ((sum << lead) >> 16) as i16);
        assert_eq!(q, lead + 5 - 16);
    }

    #[test]
    fn only_every_delta_th_sample_is_accumulated() {
        let x = [1i16, 100, 1, 100];
        let mut q = 0;
        let strided = dotprod_satcont(&x, &x, 0, 0, &mut q, 4, 2);
        let mut q_two = 0;
        let two = dotprod_satcont(&[1, 1], &[1, 1], 0, 0, &mut q_two, 2, 1);
        assert_eq!((strided, q), (two, q_two));
    }
}
