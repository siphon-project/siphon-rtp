//! TS 26.442 `lib_enc/bass_psfilter_enc.c`: the estimate of the gain of the adaptive bass
//! post-filter of the LPD (MODE2) core (TS 26.445 §5.3.3.2.3): the encoder runs the post-filter's
//! pitch predictor on the synthesis, low-passes the noise it would remove and quantises the gain
//! (2 bits) that would minimise the error to the original signal.
//!
//! `Overflow` and `Carry`: nothing here reads them.

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{L_FILT, L_FILT16K, L_FRAME16K, L_SUBFR};
use crate::evs::com::basop_util::{
    basop_util_divide3232_scale, basop_util_inv_log2, basop_util_log2, get_scale_factor16,
};
use crate::evs::enc::state::MemBpf;
use crate::evs::rom::{FILT_LP, FILT_LP_16KHZ};
use crate::itu::basic_ops::{
    add, extract_h, l_add, l_deposit_h, l_deposit_l, l_mac, l_mult, l_shl, l_shr, l_sub, negate,
    norm_l, round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_msu0, l_mult0, mac_r};

/// Samples of the noise and error buffers (`L_FILT16k + 2 * L_SUBFR`).
const BUFFER: usize = L_FILT16K as usize + 2 * L_SUBFR as usize;

/// `log2(0.01)` in 15Q16, the energy floor of a silent error (`0xFFF95B2C`).
const LOG2_ENERGY_FLOOR: i32 = 0xFFF9_5B2C_u32 as i32;

/// `bass_pf_enc`: estimates the gain factor of the bass post-filter of the frame of `l_frame`
/// samples from the original `orig` and the synthesis `syn` (12.8 kHz, the pitch periods `t_sf` and
/// pitch gains `gain_t_sf` of its subframes of `l_subfr` samples), updating the filter memory
/// `mem_bpf`. `gain_factor_param` is the quantised gain factor (0..=3) for `mode` 2, else 2.
///
/// `syn_at` and `orig_at` are the indices the reference's `syn` and `orig` pointers point at: the
/// synthesis before them (up to one pitch period) is read.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn bass_pf_enc(
    orig: &[i16],
    orig_at: usize,
    syn: &[i16],
    syn_at: usize,
    t_sf: &[i16],
    gain_t_sf: &[i16],
    l_frame: i16,
    l_subfr: i16,
    gain_factor_param: &mut i16,
    mode: i16,
    mem_bpf: &mut MemBpf,
) -> i16 {
    let mut noise_buf = [0i16; BUFFER];
    let mut error_buf = [0i16; BUFFER];

    let (p_filt, l_filt): (&[i16], i16) = if sub(l_frame, L_FRAME16K) != 0 {
        (&FILT_LP, L_FILT)
    } else {
        (&FILT_LP_16KHZ, L_FILT16K)
    };

    // noise = noise_buf + l_filt, noise_in = noise_buf + 2 * l_filt, error = error_buf,
    // error_in = error_buf + l_filt
    let filter = usize::try_from(l_filt).unwrap_or(0);
    let subframe_length = usize::try_from(l_subfr).unwrap_or(0);
    let noise = filter;
    let noise_in = 2 * filter;
    let error_in = filter;

    let mut sf: usize = 0;
    let mut snr = l_deposit_l(0);
    let mut nrg_n = l_deposit_l(0);
    let mut cross_n_d = l_deposit_l(0);
    let mut lp_error = mem_bpf.lp_error;
    let mut s2_old = mem_bpf.noise_shift_old;
    // initialization of s3 and s4 to suppress compiler warnings; s3 and s4 get initialized for
    // i_subfr == 0
    let (mut s3, mut s4) = (0i16, 0i16);

    let mut i_subfr: i16 = 0;
    while i_subfr < l_frame {
        let t = t_sf[sf];
        let syn_index =
            |offset: i32| (syn_at as isize + isize::from(i_subfr) + offset as isize) as usize;
        let orig_index = |i: usize| orig_at + usize::try_from(i_subfr).unwrap_or(0) + i;
        let s2;

        let mut lg = sub(sub(l_frame, t), i_subfr);
        if lg < 0 {
            lg = 0;
        }
        if sub(lg, l_subfr) > 0 {
            lg = l_subfr;
        }
        let lg_len = usize::try_from(lg).unwrap_or(0);

        if gain_t_sf[sf] > 0 {
            // get headroom for used part of syn
            let mut tmp16 = add(lg, shl(t, 1)).max(add(l_subfr, t));
            let hr = get_scale_factor16(&syn[syn_index(-i32::from(t))..], tmp16);
            let mut s1 = sub(hr, 3);

            let mut tmp = l_deposit_l(1);
            let mut nrg = l_deposit_l(1);

            for i in 0..lg_len {
                let at = i as i32;
                let mut tmp32 = l_mult(syn[syn_index(at - i32::from(t))], 0x4000);
                tmp32 = l_mac(tmp32, syn[syn_index(at + i32::from(t))], 0x4000);
                tmp16 = round_word(l_shl(tmp32, s1)); // Q0+s1

                tmp = l_mac0(tmp, shl(syn[syn_index(at)], s1), tmp16); // Q0+2*s1
                nrg = l_mac0(nrg, tmp16, tmp16); // Q0+2*s1
            }

            if sub(lg, l_subfr) < 0 {
                for i in lg_len..subframe_length {
                    let at = i as i32;
                    tmp16 = shl(syn[syn_index(at - i32::from(t))], s1); // Q0+s1
                    tmp = l_mac0(tmp, shl(syn[syn_index(at)], s1), tmp16); // Q0+2*s1
                    nrg = l_mac0(nrg, tmp16, tmp16); // Q0+2*s1
                }
            }

            // gain = tmp/nrg;
            let mut gain = basop_util_divide3232_scale(tmp, nrg, &mut tmp16);
            gain = shl(gain, tmp16); // Q15

            if gain < 0 {
                gain = 0;
            }

            let mut st = sub(norm_l(lp_error), 3);
            if sub(st, s1) < 0 && lp_error != 0 {
                s1 = st;
            }

            let mut ener2 = l_deposit_l(0);

            for i in 0..lg_len {
                let at = i as i32;
                let mut tmp32 = l_msu0(0, gain, syn[syn_index(at - i32::from(t))]);
                tmp32 = l_msu0(tmp32, gain, syn[syn_index(at + i32::from(t))]);
                tmp16 = mac_r(tmp32, gain, syn[syn_index(at)]); // Q0

                lp_error = mpy_32_16_1(lp_error, 29491); // 0.9f Q15
                lp_error = l_mac(lp_error, tmp16, 0x1000); // Q13

                tmp16 = round_word(l_shl(lp_error, s1)); // Q0+s1-3
                ener2 = l_mac0(ener2, tmp16, tmp16); // Q0+(s1-3)*2
            }

            if sub(lg, l_subfr) < 0 {
                for i in lg_len..subframe_length {
                    let at = i as i32;
                    let mut tmp32 = l_mult0(gain, syn[syn_index(at)]);
                    tmp32 = l_msu0(tmp32, gain, syn[syn_index(at - i32::from(t))]); // Q0
                    tmp16 = round_word(tmp32);

                    lp_error = mpy_32_16_1(lp_error, 29491); // 0.9f Q15
                    lp_error = l_mac(lp_error, tmp16, 0x1000); // Q13

                    tmp16 = round_word(l_shl(lp_error, s1)); // Q0+s1-3
                    ener2 = l_mac0(ener2, tmp16, tmp16); // Q0+(s1-3)*2
                }
            }

            st = shl(sub(s1, 3), 1);

            if ener2 > 0 {
                ener2 = l_shr(basop_util_log2(ener2), 9); // 15Q16
                ener2 = l_add(ener2, l_deposit_h(sub(31, st)));
            } else {
                ener2 = LOG2_ENERGY_FLOOR; // log2(0.01) (15Q16)
            }

            mem_bpf.lp_error_ener = l_add(
                mpy_32_16_1(l_sub(mem_bpf.lp_error_ener, ener2), 32440), // 0.99f Q15
                ener2,
            ); // 15Q16

            st = add(st, 6);
            ener2 = l_sub(mem_bpf.lp_error_ener, l_deposit_h(sub(31, st)));
            if ener2 >= 0 {
                tmp16 = add(extract_h(ener2), 1);
                ener2 = l_sub(ener2, l_deposit_h(tmp16));
                tmp = l_shr(tmp, tmp16);
                nrg = l_shr(nrg, tmp16);
            }
            ener2 = basop_util_inv_log2(l_shl(ener2, 9)); // Q0+2*s1

            let mut tmp32 = l_add(l_shr(nrg, 1), l_shr(ener2, 1));
            if tmp32 == 0 {
                tmp32 = l_deposit_l(1);
            }
            tmp16 = basop_util_divide3232_scale(tmp, tmp32, &mut st);
            tmp16 = shl(tmp16, sub(st, 2)); // Q15

            if sub(tmp16, 16384) > 0 {
                tmp16 = 16384; // 0.5f Q15
            }
            if tmp16 < 0 {
                tmp16 = 0;
            }

            s2 = hr;

            for i in 0..lg_len {
                let at = i as i32;
                let mut tmp32 = l_msu0(0, tmp16, syn[syn_index(at - i32::from(t))]);
                tmp32 = l_msu0(tmp32, tmp16, syn[syn_index(at + i32::from(t))]);
                tmp32 = l_mac(tmp32, tmp16, syn[syn_index(at)]);
                noise_buf[noise_in + i] = round_word(l_shl(tmp32, s2)); // Q0+s2

                error_buf[error_in + i] = sub(orig[orig_index(i)], syn[syn_index(at)]);
                // Q0
            }

            if sub(lg, l_subfr) < 0 {
                for i in lg_len..subframe_length {
                    let at = i as i32;
                    let mut tmp32 = l_mult0(tmp16, syn[syn_index(at)]);
                    tmp32 = l_msu0(tmp32, tmp16, syn[syn_index(at - i32::from(t))]);
                    noise_buf[noise_in + i] = round_word(l_shl(tmp32, s2)); // Q0+s2

                    error_buf[error_in + i] = sub(orig[orig_index(i)], syn[syn_index(at)]);
                    // Q0
                }
            }
        } else {
            noise_buf[noise_in..noise_in + subframe_length].fill(0);
            error_buf[error_in..error_in + subframe_length].fill(0);
            s2 = s2_old;
        }

        let mut tmp16 = shl(l_filt, 1);
        let history = usize::try_from(tmp16).unwrap_or(0);

        // copy history buffers (rescale noise history to new exponent)
        let mut st = sub(s2, s2_old);
        for (i, value) in noise_buf.iter_mut().enumerate().take(history) {
            *value = shl(mem_bpf.noise_buf[i], st);
        }
        mem_bpf.noise_buf[..history]
            .copy_from_slice(&noise_buf[subframe_length..subframe_length + history]);
        s2_old = s2;

        error_buf[..filter].copy_from_slice(&mem_bpf.error_buf[..filter]);
        mem_bpf.error_buf[..filter]
            .copy_from_slice(&error_buf[subframe_length..subframe_length + filter]);

        // get noise shift
        st = get_scale_factor16(&noise_buf[noise - filter..], add(l_subfr, shl(l_filt, 1)));
        st = add(sub(st, 3), s2);
        if i_subfr == 0 {
            s3 = st;
        }
        tmp16 = sub(st, s3);
        if tmp16 < 0 {
            nrg_n = l_shl(nrg_n, (-15).max(shl(tmp16, 1)));
            cross_n_d = l_shl(cross_n_d, tmp16);
            s3 = st;
        }

        // get error shift
        st = get_scale_factor16(&error_buf, l_subfr);
        st = sub(st, 3);
        if i_subfr == 0 {
            s4 = st;
        }
        tmp16 = sub(st, s4);
        if tmp16 < 0 {
            cross_n_d = l_shl(cross_n_d, tmp16);
            // The reference also rescales nrg1 and nrg2 here; both are reset right below, before
            // anything reads them, so the shifts have no effect.
            s4 = st;
        }

        let mut nrg1 = l_deposit_l(1);
        let mut nrg2 = l_deposit_l(1);

        // substract from voiced speech low-pass filtered noise
        st = sub(s3.min(s4), 1);
        let st2 = sub(s3, s2);
        let st3 = sub(st, s2);
        for i in 0..subframe_length {
            let mut n = l_mult(p_filt[0], noise_buf[noise + i]); // Q16+s2

            for j in 1..=filter {
                n = l_mac(n, p_filt[j], noise_buf[noise + i - j]);
                n = l_mac(n, p_filt[j], noise_buf[noise + i + j]);
            }

            // for optimal g
            tmp16 = round_word(l_shl(n, st2)); // Q0+s3
            let d = shl(error_buf[i], s4); // Q0+s4
            nrg_n = l_mac0(nrg_n, tmp16, tmp16); // Q0+2*s3
            cross_n_d = l_mac0(cross_n_d, tmp16, d); // Q0+s3+s4

            // for evaluating SNR
            tmp16 = round_word(l_shl(n, st3)); // Q0+st
            tmp16 = add(tmp16, shl(error_buf[i], st)); // Q0+st
            nrg1 = l_mac0(nrg1, tmp16, tmp16); // Q0+2*st
            nrg2 = l_mac0(nrg2, d, d); // Q0+2*s4
        }

        // SegSNR
        snr = l_add(
            snr,
            l_shr(l_sub(basop_util_log2(nrg2), basop_util_log2(nrg1)), 9),
        ); // 15Q16
        snr = l_add(snr, l_deposit_h(shl(sub(st, s4), 1)));

        sf += 1;
        i_subfr = add(i_subfr, l_subfr);
    }

    if nrg_n == 0 {
        nrg_n = l_deposit_l(1);
    }

    // Compute and quantize optimal gain: optimal gain = -<n,d>/<n,n>
    *gain_factor_param = 2;
    if sub(mode, 2) == 0 {
        // *gain_factor_param = (int)(-2.f*(cross_n_d/nrg_n)+0.5f);
        let mut st: i16 = 0;
        let mut tmp16 = basop_util_divide3232_scale(cross_n_d, nrg_n, &mut st); // Q15-st-s3+s4
        tmp16 = shl(negate(tmp16), add(sub(add(st, s3), s4), 1 - 14)); // Q1
        tmp16 = shr(add(tmp16, 1), 1); // Q0

        *gain_factor_param = tmp16;
        if sub(tmp16, 3) > 0 {
            *gain_factor_param = 3;
        }
        if tmp16 < 0 {
            *gain_factor_param = 0;
        }

        // If optimal gain negatif or zero but snr still positif->gain=0.5f
        if snr > 0 && *gain_factor_param == 0 {
            *gain_factor_param = 1;
        }
    }

    mem_bpf.lp_error = lp_error;
    mem_bpf.noise_shift_old = s2_old;

    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(mode: i16, gain: i16, synth_scale: i16) -> (i16, MemBpf) {
        let mut mem = MemBpf::zeroed();
        let mut orig = [0i16; 600];
        let mut syn = [0i16; 600];
        for i in 0..600 {
            let phase = (i as i16 % 50) - 25;
            orig[i] = phase * 100;
            syn[i] = phase * synth_scale;
        }
        let t_sf = [50i16; 5];
        let gain_t_sf = [gain; 5];
        let mut param = -1;
        let result = bass_pf_enc(
            &orig, 300, &syn, 300, &t_sf, &gain_t_sf, 256, 64, &mut param, mode, &mut mem,
        );
        assert_eq!(result, 0);
        (param, mem)
    }

    #[test]
    fn modes_other_than_two_leave_the_gain_factor_at_two() {
        assert_eq!(run(1, 12000, 90).0, 2);
        assert_eq!(run(0, 12000, 90).0, 2);
    }

    #[test]
    fn mode_two_quantises_the_gain_to_two_bits() {
        let (param, mem) = run(2, 12000, 90);
        assert!((0..=3).contains(&param), "{param}");
        assert_ne!(mem.lp_error_ener, 0, "the error energy memory is updated");
    }

    #[test]
    fn a_frame_without_pitch_gain_clears_the_noise_history_and_keeps_the_exponent() {
        let (param, mem) = run(2, 0, 90);
        assert!((0..=3).contains(&param));
        assert_eq!(mem.noise_shift_old, 0);
        assert_eq!(mem.lp_error, 0);
    }
}
