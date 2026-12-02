//! TS 26.442 `lib_enc/detect_transient_fx.c`: transient detection of the HQ core and of the
//! bandwidth extension (`detect_transient_fx`) with its high-pass filter (`hp_filter_fx`).
//!
//! `Overflow` and `Carry`: the one read site is the `Energy = L_add(L_tmp, L_tmp2)` of the
//! non-8 kHz branch, which clears `Overflow` itself first; the flag is set by that `L_add` alone
//! (the accumulations before it are not looked at), so it is computed from the wide sum.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    ACELP_24K40, FB_BWE, FB_TBE, HQ_16K40, HQ_CORE, INACTIVE, L_FRAME48K, L_FRAME8K, MODE2, SWB,
    SWB_BWE, SWB_TBE,
};
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    add, div_s, extract_l, l_add, l_deposit_l, l_mac, l_mult, l_shr, l_sub, norm_s, round_word,
    shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0};

/// `hp_filter_fx`: the first-order high-pass filter `y[i] = 0.4931 * y[i-1] + 0.7466 * (x[i] -
/// x[i-1])` over `l` samples, with `oldx` / `oldy` the input and output before the first sample
/// (updated to the last ones).
fn hp_filter(x: &[i16], y: &mut [i16], oldy: &mut i16, oldx: &mut i16, l: i16) {
    // y[0] = 0.4931 * oldy + 0.7466 * (x[0] - oldx)
    let mut l_tmp = l_mult(sub(x[0], *oldx), 24465); // Q_new+16
    l_tmp = l_mac(l_tmp, *oldy, 16158);
    y[0] = round_word(l_tmp); // Q_new

    for i in 1..l as usize {
        // y[i] = 0.4931 * y[i-1] + 0.7466 * (x[i] - x[i-1])
        let mut l_tmp = l_mult(sub(x[i], x[i - 1]), 24465);
        l_tmp = l_mac(l_tmp, y[i - 1], 16158);
        y[i] = round_word(l_tmp);
    }

    *oldx = x[l as usize - 1];
    *oldy = y[l as usize - 1];
}

/// `detect_transient_fx`: whether the `l` samples of `in_` (Q`q_new`; 8 kHz frame, or 32 or 48 kHz)
/// hold a transient. The block energies of the high-passed signal are compared with their long
/// term energy; the hangover and the long term energy are kept in `st`.
pub fn detect_transient(
    in_: &[i16],
    l: i16,
    coder_type: i16,
    q_new: i16,
    st: &mut EncoderState,
) -> i16 {
    let mut out_filt = [0i16; L_FRAME48K as usize];
    let mut position: i16 = 0;
    let mut e_in: i32 = 0;
    let mut e_out: i32 = 0;
    let mut energy_in = [0i32; 5];
    let mut thres: i16 = 0;
    let mut is_transient: i16 = 0;
    let len = l as usize;

    if sub(st.last_extl, st.extl) != 0 {
        st.transient_hang_over = 0;
        st.old_hpfilt_in = 0;
        st.old_hpfilt_out = 0;
    }

    // High pass filter. The reference passes `old_hpfilt_in` as the filter's `oldy` and
    // `old_hpfilt_out` as its `oldx` (the state names are the other way round).
    hp_filter(
        in_,
        &mut out_filt,
        &mut st.old_hpfilt_in,
        &mut st.old_hpfilt_out,
        l,
    );

    // Long term energy
    let mut energy_lt: i32;
    if sub(st.last_extl, st.extl) != 0
        || (sub(st.last_extl, st.extl) == 0 && sub(st.last_core, st.core) != 0)
        || sub(st.last_codec_mode, MODE2) == 0
    {
        energy_lt = l_deposit_l(0);
        for &sample in &out_filt[..len / 4] {
            // EnergyLT += out_filt[i] * out_filt[i]
            energy_lt = l_mac0(energy_lt, sample, sample); // 2Q_new
        }
    } else {
        energy_lt = l_add(st.energy_lt, 0); // 2Q_new
    }

    if sub(l, L_FRAME8K) == 0 {
        energy_in[0] = st.energy_old;

        // Compute block energy
        for blk in 0..4usize {
            let mut energy = l_deposit_l(0);
            energy_in[blk + 1] = l_deposit_l(0);
            for i in 0..len / 4 {
                let mut temp16 = extract_l(l_shr(i32::from(out_filt[i + blk * (len / 4)]), 12));
                energy = l_add(energy, l_mult0(temp16, temp16));

                temp16 = shr(in_[i + blk * (len / 4)], q_new);
                energy_in[blk + 1] = l_add(energy_in[blk + 1], l_mult0(temp16, temp16));
            }
            e_in = l_add(e_in, energy_in[blk + 1]);
            e_out = l_add(e_out, energy);

            thres = 2185; // 1/15
            if l_sub(mult_32_16(energy, 5461), energy_lt) > 0 {
                is_transient = 1;
                position = blk as i16;
            }

            energy_lt = l_add(mult_32_16(energy_lt, 24576), mult_32_16(energy, 8192));
        }
    } else {
        // Compute block energy
        for blk in 0..4usize {
            let mut l_tmp = l_deposit_l(0);
            let mut i = 0usize;
            while i < len / 8 {
                let x = out_filt[i + blk * (len / 4)];
                l_tmp = l_mac0(l_tmp, x, x); // 2Q_new
                i += 1;
            }

            let mut l_tmp2 = l_deposit_l(0);
            while i < len / 4 {
                let x = out_filt[i + blk * (len / 4)];
                l_tmp2 = l_mac0(l_tmp2, x, x); // 2Q_new
                i += 1;
            }

            // Overflow = 0; Energy = L_add(L_tmp, L_tmp2); shift = Overflow != 0
            let wide = i64::from(l_tmp) + i64::from(l_tmp2);
            let shift: i16 = i16::from(i32::try_from(wide).is_err());

            let energy = l_add(l_shr(l_tmp, shift), l_shr(l_tmp2, shift));

            if sub(st.extl, SWB_BWE) == 0 || sub(st.extl, FB_BWE) == 0 {
                // Calculate shift to get to Q0
                if l_sub(mult_32_16(energy, shl(2427, shift)), energy_lt) > 0
                    || (l_sub(mult_32_16(energy, shl(3277, shift)), energy_lt) > 0
                        && sub(coder_type, INACTIVE) == 0)
                {
                    is_transient = 1;
                    position = blk as i16;
                }
            } else {
                let mut thr: i16 = if l_sub(st.total_brate, i32::from(HQ_16K40)) <= 0
                    && sub(st.bwidth, SWB) == 0
                {
                    2427
                } else {
                    5461
                };
                thr = shl(thr, shift);

                // if (Energy > 6.0 * EnergyLT); 32*16 = Q_inp1 + Q_inp2 + 1 - 16
                if l_sub(mult_32_16(energy, thr), energy_lt) > 0 {
                    is_transient = 1;
                    position = blk as i16;
                }
            }

            // EnergyLT = 0.75 * EnergyLT + 0.25 * Energy
            energy_lt = l_add(
                mult_32_16(energy_lt, 24576),
                mult_32_16(energy, shl(8192, shift)),
            ); // 2Q_new
        }
    }

    st.energy_lt = energy_lt;

    if (sub(st.last_extl, SWB_BWE) != 0
        && sub(st.last_extl, SWB_TBE) != 0
        && sub(st.extl, SWB_BWE) == 0)
        || (sub(st.last_extl, FB_BWE) != 0
            && sub(st.last_extl, FB_TBE) != 0
            && sub(st.extl, FB_BWE) == 0)
    {
        is_transient = 0;
    }

    if is_transient != 0 && sub(l, L_FRAME8K) == 0 {
        let mut blk: i16 = 0;
        let mut e_low = l_deposit_l(0);
        for &value in &energy_in[..=position as usize] {
            blk = add(blk, 1);
            e_low = l_add(e_low, value);
        }
        let mut exp = norm_s(blk);
        let mut temp16 = div_s(16384, shl(blk, exp)); // 15 + 14 - exp
        exp = 15 + 14 - exp;
        temp16 = shl(temp16, sub(15, exp));
        e_low = mult_32_16(e_low, temp16);

        blk = 0;
        let mut e_high = l_deposit_l(0);
        for &value in &energy_in[position as usize + 1..5] {
            blk = add(blk, 1);
            e_high = l_add(e_high, value);
        }
        exp = norm_s(blk);
        temp16 = div_s(16384, shl(blk, exp)); // 15 + 14 - exp
        exp = 15 + 14 - exp;
        temp16 = shl(temp16, 15 - exp);
        e_high = mult_32_16(e_high, temp16);

        if l_sub(l_shr(e_high, 1), e_low) < 0
            && l_sub(e_high, mult_32_16(e_low, 22938)) > 0
            && l_sub(mult_32_16(e_in, thres), e_out) > 0
        {
            is_transient = 0;
        }
    }

    if l_sub(st.core_brate, i32::from(ACELP_24K40)) == 0 {
        if sub(st.last_core, HQ_CORE) != 0 || l_sub(st.last_core_brate, i32::from(ACELP_24K40)) != 0
        {
            st.transient_hang_over = 0;
            is_transient = 0;
        } else if is_transient != 0 {
            if sub(position, 3) == 0 {
                // Set Hangover
                st.transient_hang_over = 1;
            }
        } else if st.transient_hang_over != 0 {
            st.transient_hang_over = 0;
            is_transient = 1;
        }
    } else if is_transient != 0 {
        st.transient_hang_over = 1;
    } else if st.transient_hang_over != 0 {
        st.transient_hang_over = 0;
        is_transient = 1;
    }

    if sub(l, L_FRAME8K) == 0 {
        st.energy_old = energy_in[4];
    }

    is_transient
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_high_pass_filter_removes_a_constant() {
        let x = [1000i16; 32];
        let mut y = [0i16; 32];
        let (mut oldy, mut oldx) = (0, 1000);
        hp_filter(&x, &mut y, &mut oldy, &mut oldx, 32);
        assert!(y.iter().all(|&v| v == 0));
        assert_eq!((oldx, oldy), (1000, 0));
    }

    #[test]
    fn a_click_in_silence_is_a_transient_and_the_hangover_follows_it() {
        let mut st = Box::new(EncoderState::zeroed());
        st.extl = SWB_BWE;
        st.last_extl = SWB_BWE;
        st.last_core = HQ_CORE;
        st.core = HQ_CORE;
        let mut frame = [0i16; 640];
        let transient = detect_transient(&frame, 640, 0, 0, &mut st);
        assert_eq!(transient, 0);
        frame[500] = 20000;
        frame[501] = -20000;
        let transient = detect_transient(&frame, 640, 0, 0, &mut st);
        assert_eq!(transient, 1);
        assert_eq!(st.transient_hang_over, 1);
        // the following silent frame is held as a transient once, then released
        let silent = [0i16; 640];
        assert_eq!(detect_transient(&silent, 640, 0, 0, &mut st), 1);
        assert_eq!(st.transient_hang_over, 0);
        assert_eq!(detect_transient(&silent, 640, 0, 0, &mut st), 0);
    }
}
