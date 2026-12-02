//! TS 26.442 `lib_enc/swb_tbe_enc_fx.c`: the SHB gain estimation (`EstimateSHBFrameGain_fx`,
//! `EstimateSHBGainShape_fx`, `pow_off_pk_fx`).
//!
//! `Overflow` and `Carry`: nothing in these functions reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{L_FRAME16K, L_SHB_LAHEAD, NUM_SHB_SUBFR, NUM_SHB_SUBGAINS};
use crate::evs::com::math_op::{i_mult2, isqrt_lc};
use crate::evs::com::tools::root_a_over_b;
use crate::evs::rom::{SKIP_BANDS_WB_TBE, SUBWIN_SHB_FX};
use crate::itu::basic_ops::{
    add, l_add, l_mult, l_shl, l_shr, l_sub, mult_r, negate, norm_l, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0};

const MAX_32: i32 = i32::MAX;

/// `SHB_OVERLAP_LEN` = `(L_FRAME16k - L_SHB_LAHEAD) / (NUM_SHB_SUBFR - 1)`: the SWB overlap
/// length; half of it is the WB TBE one.
pub const SHB_OVERLAP_LEN: i16 = (L_FRAME16K - L_SHB_LAHEAD) / (NUM_SHB_SUBFR - 1);

/// `pow_off_pk_fx`: the energy (Q29) of the gains `a[0], a[step], ...` (`len` entries) without the
/// peak gain's.
#[must_use]
pub fn pow_off_pk(a: &[i16], len: i16, step: i16) -> i32 {
    let mut sum = l_shr(l_mult0(a[0], a[0]), 1); // Q29
    let mut j = 0usize;
    let mut i = 1i16;
    while i < len {
        let l_tmp = l_shr(l_mult0(a[i as usize], a[i as usize]), 1); // Q29
        sum = l_add(sum, l_tmp);
        if sub(a[i as usize], a[j]) > 0 {
            j = i as usize;
        }
        i = add(i, step);
    }
    let l_tmp = l_shr(l_mult0(a[j], a[j]), 1); // Q29
    l_sub(sum, l_tmp)
}

/// The mixed windowing of `EstimateSHBFrameGain_fx`: the synthesis `syn_shb` scaled sub-frame by
/// sub-frame by the gains `subgain` and overlap-added into `mod_syn` (Q16 + Q_synSHB).
fn shape_synthesis(
    length: i16,
    syn_shb: &[i16],
    subgain: &[i16],
    subwin_shb: &[i16],
    mod_syn: &mut [i32],
) {
    let length_u = length as usize;
    if sub(length, SHB_OVERLAP_LEN / 2) == 0 {
        let skip = &SKIP_BANDS_WB_TBE;
        let mut j = skip[0] as usize;
        for k in 0..length_u / 2 {
            let sum_gain = mult_r(subwin_shb[2 * k + 2], subgain[0]); // Q15
            mod_syn[j + k] = l_mult(syn_shb[j + k], sum_gain);
            mod_syn[j + k + length_u / 2] = l_mult(syn_shb[j + k + length_u / 2], subgain[0]);
        }
        let mut i = 1usize;
        while i < (NUM_SHB_SUBFR / 2) as usize {
            j = skip[i] as usize;
            for k in 0..length_u {
                let l_tmp = l_mult0(subwin_shb[k + 1], subgain[i]); // Q30
                let sum_gain =
                    round_word(l_mac0(l_tmp, subwin_shb[length_u - k - 1], subgain[i - 1])); // Q14
                mod_syn[j + k] = l_shl(l_mult(sum_gain, syn_shb[j + k]), 1);
            }
            i += 1;
        }
        for k in 0..length_u / 2 {
            j = skip[i] as usize;
            // The reference reads the global `subwin_shb_fx` here, not its `subwin_shb` argument
            // (the 11-entry WB window); the SWB window is what the WB TBE encoder's output was
            // validated with.
            let sum_gain = mult_r(SUBWIN_SHB_FX[length_u - 2 * k - 2], subgain[i - 1]); // Q15
            mod_syn[j + k] = l_mult(syn_shb[j + k], sum_gain);
        }
    } else {
        let num_join = (NUM_SHB_SUBFR / NUM_SHB_SUBGAINS) as usize;
        let join_length = i_mult2(num_join as i16, length) as usize;
        let mut j = 0usize;
        for k in 0..length_u {
            let sum_gain = mult_r(subwin_shb[k + 1], subgain[0]); // Q15
            mod_syn[j] = l_mult(syn_shb[j], sum_gain);
            j += 1;
        }
        for i in 0..(NUM_SHB_SUBGAINS - 1) as usize {
            for _ in 0..join_length - length_u {
                mod_syn[j] = l_mult(syn_shb[j], subgain[i * num_join]);
                j += 1;
            }
            for k in 0..length_u {
                let l_tmp = l_mult0(subwin_shb[length_u - k - 1], subgain[i * num_join]);
                let tmp = round_word(l_mac0(
                    l_tmp,
                    subwin_shb[k + 1],
                    subgain[(i + 1) * num_join],
                )); // Q14
                mod_syn[j] = l_shl(l_mult(tmp, syn_shb[j]), 1);
                j += 1;
            }
        }
        let last = (NUM_SHB_SUBGAINS as usize - 1) * num_join;
        for _ in 0..join_length - length_u {
            mod_syn[j] = l_mult(syn_shb[j], subgain[last]);
            j += 1;
        }
        for k in 0..length_u {
            let tmp = mult_r(subwin_shb[length_u - k - 1], subgain[last]); // Q15
            mod_syn[j] = l_mult(tmp, syn_shb[j]);
            j += 1;
        }
    }
}

/// `EstimateSHBFrameGain_fx`: the overall gain `gain_frame` (Q18) that scales the synthesised SHB
/// `syn_shb` (Q`q_syn_shb`) shaped by `subgain` (Q15) to the energy of the original `ori_shb`
/// (Q`q_ori_shb`), windowed by `win_shb` at both ends. `n_subfr_saturation` is the number of
/// sub-frames whose energy saturated in [`estimate_shb_gain_shape`].
pub fn estimate_shb_frame_gain(
    length: i16,
    ori_shb: &[i16],
    q_ori_shb: i16,
    syn_shb: &[i16],
    q_syn_shb: i16,
    subgain: &[i16],
    gain_frame: &mut i32,
    win_shb: &[i16],
    subwin_shb: &[i16],
    n_subfr_saturation: i16,
) {
    let mut mod_syn = [0i32; (L_FRAME16K + L_SHB_LAHEAD) as usize];
    let mut l_frame = L_FRAME16K as usize;
    let mut l_shb_lahead = L_SHB_LAHEAD as usize;
    let mut scaling: i16 = 0;

    if sub(length, SHB_OVERLAP_LEN / 2) == 0 {
        l_frame = (L_FRAME16K / 4) as usize;
        l_shb_lahead = (L_SHB_LAHEAD / 4) as usize;
    }
    // apply the gain for each sub-frame and overlap-add the output signal
    shape_synthesis(length, syn_shb, subgain, subwin_shb, &mut mod_syn);

    // adjust the frame energy
    let mut ori_nrg: i32 = 0;
    let mut syn_nrg: i32 = 0;
    let mut i = 0usize;
    while i < l_shb_lahead {
        let mut sig = mult_r(ori_shb[i], win_shb[i]); // Q_oriSHB
        ori_nrg = l_mac0(ori_nrg, sig, sig); // 2 * Q_oriSHB
        sig = round_word(mult_32_16(mod_syn[i], win_shb[i])); // Q_synSHB
        syn_nrg = l_mac0(syn_nrg, sig, sig); // 2 * Q_synSHB
        i += 1;
    }
    while i < l_frame {
        ori_nrg = l_mac0(ori_nrg, ori_shb[i], ori_shb[i]); // 2 * Q_oriSHB
        let sig = round_word(mod_syn[i]); // Q_oriSHB
        syn_nrg = l_mac0(syn_nrg, sig, sig); // 2 * Q_oriSHB
        i += 1;
    }
    let tmp = l_frame + l_shb_lahead;
    while i < tmp {
        let mut sig = mult_r(ori_shb[i], win_shb[l_frame + l_shb_lahead - 1 - i]); // Q_oriSHB
        ori_nrg = l_mac0(ori_nrg, sig, sig); // 2 * Q_oriSHB
        sig = round_word(mult_32_16(
            mod_syn[i],
            win_shb[l_frame + l_shb_lahead - 1 - i],
        )); // Q_oriSHB
        syn_nrg = l_mac0(syn_nrg, sig, sig); // 2 * Q_oriSHB
        i += 1;
    }

    if l_sub(ori_nrg, MAX_32) == 0 {
        // the original energy saturated: recompute it from the halved signal
        scaling = negate(shr(n_subfr_saturation, 1).wrapping_add(1));
        ori_nrg = 0;
        i = 0;
        while i < l_shb_lahead {
            let sig = mult_r(shl(ori_shb[i], scaling), win_shb[i]);
            ori_nrg = l_mac0(ori_nrg, sig, sig); // 2 * Q_oriSHB + 2 * scaling
            i += 1;
        }
        while i < l_frame {
            let sig = shl(ori_shb[i], scaling);
            ori_nrg = l_mac0(ori_nrg, sig, sig);
            i += 1;
        }
        while i < tmp {
            let sig = mult_r(
                shl(ori_shb[i], scaling),
                win_shb[l_frame + l_shb_lahead - 1 - i],
            );
            ori_nrg = l_mac0(ori_nrg, sig, sig);
            i += 1;
        }
    }

    let mut exp_out: i16 = 0;
    let l_tmp = root_a_over_b(ori_nrg, 2 * q_ori_shb, syn_nrg, 2 * q_syn_shb, &mut exp_out);
    exp_out = sub(exp_out, scaling);
    *gain_frame = l_shl(l_tmp, sub(exp_out, 13)); // Q18
}

/// The per-gain accumulation of the original and synthesised energies for the WB TBE gain shape
/// (the two sub-frames of one gain), written to `l_subgain` / `norm`.
fn gain_shape_energies_wb(
    length: i16,
    ori_shb: &[i16],
    q_ori_shb: i16,
    syn_shb: &[i16],
    q_syn_shb: i16,
    subwin: &[i16],
    l_subgain: &mut [i32],
    norm: &mut [i16],
) -> i16 {
    let skip = &SKIP_BANDS_WB_TBE;
    let length_u = length as usize;
    let length2 = shl(length, 1) as usize;
    let mut ori_nrg: i32 = 0;
    let mut syn_nrg: i32 = 0;
    let mut n_max: i16 = -32768;
    let mut n: i16 = 0;

    for i in 0..(NUM_SHB_SUBFR / 2) as usize {
        if i & 1 == 0 {
            ori_nrg = 0;
            syn_nrg = 0;
        }
        let j = skip[i] as usize;
        let mut k;
        if i == 0 {
            k = 0usize;
            while k < length_u / 2 {
                let mut sig = mult_r(ori_shb[j + k], subwin[2 * k + 2]); // Q_oriSHB
                ori_nrg = l_mac0(ori_nrg, sig, sig); // 2 * Q_oriSHB
                sig = mult_r(syn_shb[j + k], subwin[2 * k + 2]); // Q_synSHB
                syn_nrg = l_mac0(syn_nrg, sig, sig); // 2 * Q_synSHB
                k += 1;
            }
            while k < length_u {
                let mut sig = ori_shb[j + k];
                ori_nrg = l_mac0(ori_nrg, sig, sig);
                sig = syn_shb[j + k];
                syn_nrg = l_mac0(syn_nrg, sig, sig);
                k += 1;
            }
        } else {
            k = 0usize;
            while k < length_u {
                let mut sig = mult_r(ori_shb[j + k], subwin[k + 1]); // Q_oriSHB
                ori_nrg = l_mac0(ori_nrg, sig, sig); // 2 * Q_oriSHB
                sig = mult_r(syn_shb[j + k], subwin[k + 1]); // Q_synSHB
                syn_nrg = l_mac0(syn_nrg, sig, sig); // 2 * Q_synSHB
                k += 1;
            }
        }
        if i == (NUM_SHB_SUBFR / 2) as usize - 1 {
            let length_tmp = length2 - (shr(length, 1) as usize);
            while k < length_tmp {
                let mut sig = mult_r(ori_shb[j + k], subwin[3 * length_u - 2 * k - 2]); // Q_oriSHB
                ori_nrg = l_mac0(ori_nrg, sig, sig);
                sig = mult_r(syn_shb[j + k], subwin[3 * length_u - 2 * k - 2]); // Q_synSHB
                syn_nrg = l_mac0(syn_nrg, sig, sig);
                k += 1;
            }
        } else {
            while k < length2 {
                let mut sig = mult_r(ori_shb[j + k], subwin[2 * length_u - k - 1]);
                ori_nrg = l_mac0(ori_nrg, sig, sig);
                sig = mult_r(syn_shb[j + k], subwin[2 * length_u - k - 1]);
                syn_nrg = l_mac0(syn_nrg, sig, sig);
                k += 1;
            }
        }
        if (i & 1) == 1 {
            l_subgain[i / 2] =
                root_a_over_b(ori_nrg, 2 * q_ori_shb, syn_nrg, 2 * q_syn_shb, &mut n); // Q(31 - n)
            norm[i / 2] = n;
            if sub(norm[i / 2], n_max) > 0 {
                n_max = norm[i / 2];
            }
        }
    }
    n_max
}

/// The per-gain energies for the SWB TBE gain shape (four gains over `join_length` samples each),
/// written to `l_subgain` / `norm`; a gain whose original energy saturates is recomputed on the
/// halved signal and counted in `n_subfr_saturation`.
fn gain_shape_energies_swb(
    length: i16,
    ori_shb: &[i16],
    q_ori_shb: i16,
    syn_shb: &[i16],
    q_syn_shb: i16,
    subwin: &[i16],
    n_subfr_saturation: &mut Option<&mut i16>,
    l_subgain: &mut [i32],
    norm: &mut [i16],
) -> i16 {
    let length_u = length as usize;
    let num_join = NUM_SHB_SUBFR / NUM_SHB_SUBGAINS;
    let join_length = i_mult2(num_join, length) as usize;
    let mut n_max: i16 = -32768;
    let mut n: i16 = 0;

    for i in 0..NUM_SHB_SUBGAINS as usize {
        let mut ori_nrg: i32 = 0;
        let mut syn_nrg: i32 = 0;
        let j = join_length * i;
        for k in 0..length_u {
            let mut sig = mult_r(ori_shb[j + k], subwin[k + 1]); // Q_oriSHB
            ori_nrg = l_mac0(ori_nrg, sig, sig); // 2 * Q_oriSHB
            sig = mult_r(syn_shb[j + k], subwin[k + 1]);
            syn_nrg = l_mac0(syn_nrg, sig, sig);
        }
        for k in 0..join_length - length_u {
            let mut sig = mult_r(ori_shb[length_u + j + k], 32767);
            ori_nrg = l_mac0(ori_nrg, sig, sig);
            sig = mult_r(syn_shb[length_u + j + k], 32767);
            syn_nrg = l_mac0(syn_nrg, sig, sig);
        }
        for k in 0..length_u {
            let mut sig = mult_r(ori_shb[j + join_length + k], subwin[length_u - k - 1]);
            ori_nrg = l_mac0(ori_nrg, sig, sig);
            sig = mult_r(syn_shb[j + join_length + k], subwin[length_u - k - 1]);
            syn_nrg = l_mac0(syn_nrg, sig, sig);
        }
        // only the SWB gain can saturate: its frame is the longer one
        let mut scaling: i16 = 0;
        if l_sub(ori_nrg, MAX_32) == 0 {
            if let Some(count) = n_subfr_saturation.as_deref_mut() {
                *count = add(*count, 1);
            }
            scaling = -1;
            ori_nrg = 0;
            for k in 0..length_u {
                let sig = mult_r(ori_shb[j + k], subwin[k + 1]);
                ori_nrg = l_mac0(ori_nrg, sig, sig); // 2 * Q_oriSHB - 2
            }
            for k in 0..join_length - length_u {
                let sig = shr(ori_shb[length_u + j + k], 1);
                ori_nrg = l_mac0(ori_nrg, sig, sig);
            }
            for k in 0..length_u {
                let sig = mult_r(
                    shr(ori_shb[j + join_length + k], 1),
                    subwin[length_u - k - 1],
                );
                ori_nrg = l_mac0(ori_nrg, sig, sig);
            }
        }
        l_subgain[i] = root_a_over_b(ori_nrg, 2 * q_ori_shb, syn_nrg, 2 * q_syn_shb, &mut n); // Q(31 - n)
        n = sub(n, scaling);
        norm[i] = n;
        if sub(norm[i], n_max) > 0 {
            n_max = norm[i];
        }
    }
    n_max
}

/// `EstimateSHBGainShape_fx`: the temporal gain shape `subgain` (Q15; four gains, or the four WB
/// TBE ones) of the synthesis `syn_shb` against the original `ori_shb`, normalised to unit
/// energy. `n_subfr_saturation` counts the SWB gains whose energy saturated.
pub fn estimate_shb_gain_shape(
    length: i16,
    ori_shb: &[i16],
    q_ori_shb: i16,
    syn_shb: &[i16],
    q_syn_shb: i16,
    subgain: &mut [i16],
    subwin: &[i16],
    mut n_subfr_saturation: Option<&mut i16>,
) {
    let mut l_subgain = [0i32; NUM_SHB_SUBFR as usize];
    let mut norm = [0i16; NUM_SHB_SUBFR as usize];
    let mut l_sum_gain: i32 = 0;
    let mut num_gains = NUM_SHB_SUBGAINS;

    let n_max;
    if sub(length, SHB_OVERLAP_LEN / 2) == 0 {
        num_gains = NUM_SHB_SUBFR / 4;
        n_max = gain_shape_energies_wb(
            length,
            ori_shb,
            q_ori_shb,
            syn_shb,
            q_syn_shb,
            subwin,
            &mut l_subgain,
            &mut norm,
        );
    } else {
        n_max = gain_shape_energies_swb(
            length,
            ori_shb,
            q_ori_shb,
            syn_shb,
            q_syn_shb,
            subwin,
            &mut n_subfr_saturation,
            &mut l_subgain,
            &mut norm,
        );
    }

    for i in 0..num_gains as usize {
        subgain[i] = round_word(l_shl(l_subgain[i], sub(norm[i], n_max.wrapping_add(1)))); // Q(14 - n_max)
        l_sum_gain = l_mac0(l_sum_gain, subgain[i], subgain[i]); // Q(28 - 2 * n_max)
    }

    // normalise the sub-gains
    let mut n = norm_l(l_sum_gain);
    l_sum_gain = l_shl(l_sum_gain, n);
    n = sub(31, add(n, sub(28, n_max.wrapping_mul(2))));
    let norm_fact = isqrt_lc(l_sum_gain, &mut n);
    for i in 0..num_gains as usize {
        let l_tmp = mult_32_16(norm_fact, subgain[i]); // Q(30 - n - n_max)
        subgain[i] = round_word(l_shl(l_tmp, add(n, n_max.wrapping_add(1)))).max(3277);
        // Q15
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::rom::{SUBWIN_WB_FX, WINDOW_SHB_FX, WINDOW_WB_FX};

    fn ramp(length: usize, amplitude: i16) -> Vec<i16> {
        (0..length)
            .map(|i| (((i * 37) % 200) as i16 - 100).wrapping_mul(amplitude / 100))
            .collect()
    }

    #[test]
    fn the_overlap_length_is_twenty() {
        assert_eq!(SHB_OVERLAP_LEN, 20);
    }

    #[test]
    fn the_peak_gain_is_left_out_of_the_off_peak_energy() {
        // gains 0.5, 1.0, 0.25 (Q15): half the squares of the others, in Q29
        let gains = [16384i16, 32767, 8192];
        let off_peak = pow_off_pk(&gains, 3, 1);
        let expected = ((i64::from(16384).pow(2) + i64::from(8192).pow(2)) / 2) as i32;
        assert_eq!(off_peak, expected);
        // a step of 2 never reaches the peak at index 1: only the first gain remains
        assert_eq!(
            pow_off_pk(&gains, 3, 2),
            (i64::from(16384).pow(2) / 2) as i32
        );
    }

    #[test]
    fn equal_signals_give_unit_gain_shapes() {
        let signal = ramp(340, 2000);
        let mut subgain = [0i16; 16];
        estimate_shb_gain_shape(
            SHB_OVERLAP_LEN,
            &signal,
            0,
            &signal,
            0,
            &mut subgain,
            &SUBWIN_SHB_FX,
            None,
        );
        // four equal gains normalised to unit energy: each 0.5 in Q15
        assert!(
            subgain[..4].iter().all(|&gain| (gain - 16384).abs() < 400),
            "{subgain:?}"
        );
    }

    #[test]
    fn a_weaker_synthesis_needs_a_proportionally_larger_frame_gain() {
        let original = ramp(340, 4000);
        let synthesis: Vec<i16> = original.iter().map(|&sample| sample / 2).collect();
        let gain_shape = [16384i16; 16];
        let mut gain_frame = 0;
        estimate_shb_frame_gain(
            SHB_OVERLAP_LEN,
            &original,
            0,
            &synthesis,
            0,
            &gain_shape,
            &mut gain_frame,
            &WINDOW_SHB_FX,
            &SUBWIN_SHB_FX,
            0,
        );
        assert!(gain_frame > 0);
        let mut half_gain = 0;
        estimate_shb_frame_gain(
            SHB_OVERLAP_LEN,
            &original,
            0,
            &original,
            0,
            &gain_shape,
            &mut half_gain,
            &WINDOW_SHB_FX,
            &SUBWIN_SHB_FX,
            0,
        );
        assert!(gain_frame > half_gain);
    }

    #[test]
    fn the_wb_estimates_use_the_short_windows() {
        let signal = ramp(100, 3000);
        let mut subgain = [0i16; 16];
        estimate_shb_gain_shape(
            SHB_OVERLAP_LEN / 2,
            &signal,
            0,
            &signal,
            0,
            &mut subgain,
            &SUBWIN_WB_FX,
            None,
        );
        assert!(subgain[..4].iter().all(|&gain| gain >= 3277));
        let mut gain_frame = 0;
        estimate_shb_frame_gain(
            SHB_OVERLAP_LEN / 2,
            &signal,
            0,
            &signal,
            0,
            &[16384; 16],
            &mut gain_frame,
            &WINDOW_WB_FX,
            &SUBWIN_WB_FX,
            0,
        );
        assert!(gain_frame != 0);
    }
}
