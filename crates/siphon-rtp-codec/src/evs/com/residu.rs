//! LP analysis (residual) filtering `A(z)` (TS 26.442 `lib_com/residu_fx.c`).
//!
//! The reference reads the input history through negative indices (`x[i - 16]`), so the input is
//! the whole buffer plus the index the C pointer points at (`x_at`).

use crate::evs::cnst::{HO_HIST_SIZE, L_SUBFR, M, NB, WB};
use crate::evs::rom::CNG_BURST_ATT_FX;
use crate::itu::basic_ops::{add, l_mac, l_mult, l_shl, mult_r, norm_s, round_word, shl, sub};

/// `Residu3_fx`: order-16 residual `y[i] = sum_{k=0..=16} a[k]·x[i - k]` over `lg` samples, the
/// input history `x[x_at - 16..x_at]` included. `shift` raises the output Q (0 or 1 in practice).
pub fn residu3(a: &[i16], x: &[i16], x_at: usize, y: &mut [i16], lg: i16, shift: i16) {
    let mut q = add(norm_s(a[0]), 1);
    if shift != 0 {
        q = add(q, shift);
    }
    for (i, out) in y.iter_mut().enumerate().take(lg.max(0) as usize) {
        let at = x_at + i;
        let mut s = l_mult(x[at], a[0]);
        for k in 1..=16 {
            s = l_mac(s, x[at - k], a[k]);
        }
        *out = round_word(l_shl(s, q));
    }
}

/// `Residu3_lc_fx`: order-`m` residual of `x` from a zero history (only `x[i - j]` with `j <= i` is
/// read); the first output is `x[0]` shifted by `shift`.
pub fn residu3_lc(a: &[i16], m: i16, x: &[i16], y: &mut [i16], lg: i16, shift: i16) {
    let order = m.max(0) as usize;
    let lg = lg.max(0) as usize;
    let mut q = add(norm_s(a[0]), 1);
    if shift > 0 {
        q = add(q, shift);
    }
    if lg == 0 {
        return;
    }
    y[0] = shl(x[0], shift);
    for i in 1..lg {
        let mut s = l_mult(x[i], a[0]);
        for j in 1..=i.min(order) {
            s = l_mac(s, x[i - j], a[j]);
        }
        y[i] = round_word(l_shl(s, q));
    }
}

/// `Residu3_10_fx`: order-10 residual `y[i] = sum_{k=0..=10} a[k]·x[i - k]` over `lg` samples; the
/// input history `x[x_at - 10..x_at]` is read through negative indices in the reference. `shift`
/// raises the output Q.
pub fn residu3_10(a: &[i16], x: &[i16], x_at: usize, y: &mut [i16], lg: i16, shift: i16) {
    let mut q = add(norm_s(a[0]), 1);
    if shift != 0 {
        q = add(q, shift);
    }
    for (i, out) in y.iter_mut().enumerate().take(lg.max(0) as usize) {
        let at = x_at + i;
        let mut s = l_mult(x[at], a[0]);
        for k in 1..=10 {
            s = l_mac(s, x[at - k], a[k]);
        }
        s = l_shl(s, q);
        *out = round_word(s);
    }
}

/// `calc_residu_fx`: the residual `res` of the weighted `speech` (`speech[speech_at..]`, with the
/// order-16 history before it) through the quantized LP filters `p_aq` (`M + 1` Q12 coefficients
/// per `L_SUBFR` subframe, `l_frame` samples in all), then, in DTX with a hangover frame
/// (`vad_hover_flag`), the residual attenuated by the burst-handover CNG gain.
///
/// The reference takes the encoder state; the fields it reads or writes are passed by value:
/// `l_frame` (`L_frame_fx`), `opt_dtx_on` (`Opt_DTX_ON_fx`), `burst_ho_cnt` (`burst_ho_cnt_fx`,
/// updated), `bwidth` (`bwidth_fx`) and `cng_mode` (`CNG_mode_fx`).
#[allow(clippy::too_many_arguments)]
pub fn calc_residu(
    speech: &[i16],
    speech_at: usize,
    res: &mut [i16],
    p_aq: &[i16],
    l_frame: i16,
    opt_dtx_on: i16,
    burst_ho_cnt: &mut i16,
    bwidth: i16,
    cng_mode: i16,
    vad_hover_flag: i16,
    vad_flag_dtx: i16,
) {
    let stride = (M + 1) as usize;
    let mut i_subfr = 0usize;
    let mut p_aq_at = 0usize;
    while (i_subfr as i16) < l_frame {
        // calculate the residual signal
        residu3(
            &p_aq[p_aq_at..],
            speech,
            speech_at + i_subfr,
            &mut res[i_subfr..],
            L_SUBFR,
            1,
        );

        // next subframe
        p_aq_at += stride;
        i_subfr += L_SUBFR as usize;
    }

    // smoothing in case of CNG
    if opt_dtx_on != 0 && vad_hover_flag != 0 {
        // corresponds to line 504 in FLT acelp_core_enc.c
        *burst_ho_cnt = add(*burst_ho_cnt, 1);
        *burst_ho_cnt = (*burst_ho_cnt).min(HO_HIST_SIZE);
        if sub(bwidth, NB) != 0 {
            let mut offset = 5;
            if sub(bwidth, WB) == 0 && cng_mode >= 0 {
                offset = cng_mode;
            }

            // The reference indexes the table unchecked; `cng_mode` (0..=5) and `burst_ho_cnt`
            // (1..=HO_HIST_SIZE after the increment) stay inside it, so the clamp changes nothing.
            let row = usize::try_from(offset)
                .unwrap_or(0)
                .min(CNG_BURST_ATT_FX.len() - 1);
            let column = usize::try_from(sub(*burst_ho_cnt, 1)).unwrap_or(0).min(7);
            let att = CNG_BURST_ATT_FX[row][column]; // Q15

            for value in &mut res[..l_frame.max(0) as usize] {
                *value = mult_r(*value, att);
            }
        }
    } else if opt_dtx_on != 0 && vad_flag_dtx != 0 {
        *burst_ho_cnt = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An identity filter (`a[0]` = 1.0 in Q12, the rest zero) over `l_frame` samples.
    fn identity_filters(subframes: usize) -> Vec<i16> {
        let mut p_aq = vec![0i16; subframes * 17];
        for subframe in 0..subframes {
            p_aq[subframe * 17] = 4096;
        }
        p_aq
    }

    #[test]
    fn calc_residu_without_dtx_is_the_plain_residual_of_every_subframe() {
        let speech: Vec<i16> = (0..16 + 256).map(|i| (i as i16) * 7 - 500).collect();
        let mut res = [0i16; 256];
        let mut burst = 3;
        calc_residu(
            &speech,
            16,
            &mut res,
            &identity_filters(4),
            256,
            0,
            &mut burst,
            WB,
            2,
            1,
            1,
        );
        // the identity filter returns the input at twice the Q (shift 1): x * 4096 * 2 << q
        let mut want = [0i16; 256];
        for subframe in 0..4 {
            residu3(
                &identity_filters(1),
                &speech,
                16 + subframe * 64,
                &mut want[subframe * 64..],
                64,
                1,
            );
        }
        assert_eq!(res, want);
        assert_eq!(burst, 3, "without DTX the handover count is untouched");
    }

    #[test]
    fn calc_residu_counts_hangover_frames_and_attenuates_the_residual() {
        let speech: Vec<i16> = (0..16 + 256).map(|i| (i as i16) * 5 - 300).collect();
        let p_aq = identity_filters(4);
        let mut plain = [0i16; 256];
        let mut burst = 0;
        calc_residu(
            &speech, 16, &mut plain, &p_aq, 256, 0, &mut burst, WB, 1, 0, 0,
        );

        let mut res = [0i16; 256];
        calc_residu(
            &speech, 16, &mut res, &p_aq, 256, 1, &mut burst, WB, 1, 1, 0,
        );
        assert_eq!(burst, 1);
        let att = CNG_BURST_ATT_FX[1][0];
        for (got, raw) in res.iter().zip(&plain) {
            assert_eq!(*got, mult_r(*raw, att));
        }

        // a narrow-band frame counts the hangover but keeps the residual
        let mut narrow = [0i16; 256];
        calc_residu(
            &speech,
            16,
            &mut narrow,
            &p_aq,
            256,
            1,
            &mut burst,
            NB,
            1,
            1,
            0,
        );
        assert_eq!((burst, narrow), (2, plain));

        // the count saturates at the history size
        burst = HO_HIST_SIZE;
        calc_residu(
            &speech, 16, &mut res, &p_aq, 256, 1, &mut burst, WB, -1, 1, 0,
        );
        assert_eq!(burst, HO_HIST_SIZE);
    }

    #[test]
    fn calc_residu_restarts_the_handover_count_on_an_active_dtx_frame() {
        let speech = vec![0i16; 16 + 256];
        let mut res = [0i16; 256];
        let mut burst = 5;
        calc_residu(
            &speech,
            16,
            &mut res,
            &identity_filters(4),
            256,
            1,
            &mut burst,
            WB,
            0,
            0,
            1,
        );
        assert_eq!(burst, 0);
    }

    #[test]
    fn residu3_10_filters_with_history() {
        // a = [1.0 (Q12-ish 4096), 0 ...]: residual is the input scaled by the leading tap.
        let mut a = [0i16; 11];
        a[0] = 4096;
        let x = [0i16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100, 200, 300];
        let mut y = [0i16; 3];
        residu3_10(&a, &x, 10, &mut y, 3, 0);
        assert_eq!(y, [100, 200, 300]);
    }

    #[test]
    fn residu3_10_reads_the_history_taps() {
        let mut a = [0i16; 11];
        a[0] = 4096;
        a[10] = 4096;
        let mut x = [0i16; 13];
        x[0] = 50;
        x[10] = 100;
        let mut y = [0i16; 1];
        residu3_10(&a, &x, 10, &mut y, 1, 0);
        assert_eq!(y[0], 150);
    }
}
