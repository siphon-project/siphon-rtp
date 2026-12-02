//! TS 26.442 `lib_enc/qlpc_stoch.c`: the LSF weighting of the quantiser (TS 26.445 §5.2.2.1.1).

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{L_FFT, M};
use crate::evs::com::basop_util::{basop_util_add_mant_exp, inv16};
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::math_op::isqrt_lc;
use crate::evs::rom::{
    FREQ_WEIGHT_COM_FX, FREQ_WEIGHT_UV_FX, INVINTTABLE, LSF_UNIFIED_FIT_MODEL_NB,
    LSF_UNIFIED_FIT_MODEL_WB, LSF_UNIFIED_FIT_MODEL_WBHB,
};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_l, l_add, l_deposit_h, l_deposit_l, l_shl, l_shr, l_sub, mult_r,
    norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::l_mult0;

const MIN_LOG_FX: i32 = 0;
/// -60.0 in Q8.
const MIN_LOG_VAL_FX: i16 = -15360;

/// `Unified_weighting_fx`: the weights `w` (Q8, `order` of them) of the LSF vector `lsf`
/// (x2.56) from the FFT bin energies `bin_ener_128` (Q `q_ener`, 128 bins of the second FFT
/// set), combining a spectral-envelope weight with the inverse harmonic mean weight through a
/// fitted model. `narrow_band` and `unvoiced` are flags, `sr_core` the core sampling rate.
///
/// A bin index past the 128 bins (an LSF at exactly 6400 Hz, which the quantiser never produces)
/// reads as 0 where the reference reads the next array element.
pub fn unified_weighting(
    bin_ener_128: &[i32],
    q_ener: i16,
    lsf: &[i16],
    w: &mut [i16],
    narrow_band: i16,
    unvoiced: i16,
    sr_core: i32,
    order: i16,
) {
    let mut bin_ener_160 = [0i32; 160];

    // Config. weighting
    let (ptr_lsf_fit_model, nf, last_bin, use_160): (&[[i16; 16]; 4], i16, i16, bool) =
        if narrow_band != 0 {
            (&LSF_UNIFIED_FIT_MODEL_NB, 16384, 127, false)
        } else if l_sub(sr_core, 12800) == 0 {
            (&LSF_UNIFIED_FIT_MODEL_WB, 16384, 127, false)
        } else {
            // Fill the missing part (128~159) of the bin energy
            let half = L_FFT as usize / 2;
            bin_ener_160[..half].copy_from_slice(&bin_ener_128[..half]);

            // Find average bin energy (32 Energy)
            let mut l_tmp = l_deposit_l(0);
            for &bin in &bin_ener_160[95..127] {
                l_tmp = l_add(l_tmp, bin);
            }
            l_tmp = l_shr(l_tmp, 5);
            for bin in &mut bin_ener_160[127..160] {
                *bin = l_tmp;
            }
            (&LSF_UNIFIED_FIT_MODEL_WBHB, 20480, 159, true)
        };
    let bin_ener_fx: &[i32] = if use_160 { &bin_ener_160 } else { bin_ener_128 };
    let bin = |index: i32| -> i32 {
        usize::try_from(index)
            .ok()
            .and_then(|index| bin_ener_fx.get(index))
            .copied()
            .unwrap_or(0)
    };

    // 1) FFT weights
    let freq_w_table: &[i32; 160] = if unvoiced != 0 {
        &FREQ_WEIGHT_UV_FX
    } else {
        &FREQ_WEIGHT_COM_FX
    };

    let mut w_fft_fx = [0i16; M as usize];
    let mut norm_lsf_fx = [0i16; M as usize];

    // Use Envelope
    let mut min_fx = i16::MAX;
    for i in 0..M as usize {
        norm_lsf_fx[i] = mult_r(lsf[i], 256);
        let norm = i32::from(norm_lsf_fx[i]);

        let mut l_tmp = if norm_lsf_fx[i] == 0 {
            l_add(bin(1), 0)
        } else if norm_lsf_fx[i] == last_bin {
            l_add(bin(i32::from(last_bin) - 1), 0)
        } else {
            let l_tmp = bin(norm).max(bin(norm - 1)); // Q_ener
            bin(norm + 1).max(l_tmp) // Q_ener
        };

        if l_sub(l_tmp, MIN_LOG_FX) <= 0 {
            w_fft_fx[i] = MIN_LOG_VAL_FX; // Q8
        } else {
            let mut exp = norm_l(l_tmp);
            let frac = if l_tmp == 0 {
                0
            } else {
                log2_norm_lc(l_shl(l_tmp, exp))
            };
            exp = sub(sub(30, exp), q_ener);
            l_tmp = mpy_32_16(exp, frac, 24660); // Q14, 10*log10(2) in Q13
            w_fft_fx[i] = round_word(l_shl(l_tmp, 10)); // Q8
        }

        if sub(w_fft_fx[i], min_fx) < 0 {
            min_fx = w_fft_fx[i];
        }
    }

    for i in 0..M as usize {
        if sub(w_fft_fx[i], min_fx) == 0 {
            w_fft_fx[i] = 2048; // 2.0 in Q10
        } else {
            let mut l_tmp = l_shl(l_deposit_l(sub(w_fft_fx[i], min_fx)), 13); // Q21
            let mut exp = norm_l(l_tmp);
            let frac = round_word(l_shl(l_tmp, exp));
            exp = sub(add(exp, 21), 30);
            let tmp_fx = div_s(16384, frac);
            l_tmp = isqrt_lc(l_deposit_h(tmp_fx), &mut exp); // Q(31-exp)
            w_fft_fx[i] = round_word(l_shl(l_tmp, sub(exp, 5))); // Q10
            w_fft_fx[i] = add(w_fft_fx[i], 2048); // Q10; 2.0 in Q10
        }
        let freq_weight = freq_w_table
            .get(usize::try_from(norm_lsf_fx[i]).unwrap_or(0))
            .copied()
            .unwrap_or(0);
        w_fft_fx[i] = round_word(mult_32_16(freq_weight, w_fft_fx[i])); // Q10
    }

    // 2) IHM weights
    for i in 0..usize::try_from(order).unwrap_or(0) {
        let mut tmp1_fx = lsf[i];
        if i > 0 {
            tmp1_fx = sub(tmp1_fx, lsf[i - 1]);
        }

        let mut tmp2_fx = nf;
        if sub(i as i16, order - 1) != 0 {
            tmp2_fx = lsf[i + 1];
        }
        tmp2_fx = sub(tmp2_fx, lsf[i]);

        let mut s1: i16 = 15;
        let mut s2: i16 = 15;
        if tmp1_fx == 0 {
            tmp1_fx = 8;
        }
        tmp1_fx = inv16(tmp1_fx, &mut s1);
        if tmp2_fx == 0 {
            tmp2_fx = 8;
        }
        tmp2_fx = inv16(tmp2_fx, &mut s2);
        let first = tmp1_fx;
        s1 = basop_util_add_mant_exp(first, s1, tmp2_fx, s2, &mut tmp1_fx); // x * 2.56 / pow(2.0, 15 + |s1|)
        let mut tmp_fx = mult_r(nf, 10430);
        s2 = norm_s(tmp_fx);
        tmp_fx = shl(tmp_fx, s2);
        s1 = sub(s1, s2);

        tmp1_fx = mult_r(tmp1_fx, tmp_fx); // |s1|
        s1 = abs_s(s1);

        // 3) Fitting model combining the two weights
        let mut l_tmp = l_add(i32::from(ptr_lsf_fit_model[0][i]), 0); // Q10
        l_tmp = l_add(
            l_tmp,
            l_shl(l_mult0(ptr_lsf_fit_model[1][i], tmp1_fx), sub(-5, s1)),
        ); // Q10
        l_tmp = l_add(
            l_tmp,
            l_shl(
                l_mult0(mult_r(tmp1_fx, tmp1_fx), ptr_lsf_fit_model[2][i]),
                sub(7, shl(s1, 1)),
            ),
        );
        l_tmp = l_add(
            l_tmp,
            l_shl(l_mult0(w_fft_fx[i], ptr_lsf_fit_model[3][i]), -12),
        ); // Q10

        let inverse = INVINTTABLE.get(i + 1).copied().unwrap_or(0);
        if l_sub(l_shl(l_tmp, 5), i32::from(inverse)) < 0 {
            w[i] = shr(inverse, 7);
        } else if norm_l(l_tmp) < 14 {
            w[i] = i16::MAX;
        } else {
            w[i] = extract_l(l_shr(l_tmp, 2));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ramp_lsf() -> [i16; 16] {
        let mut lsf = [0i16; 16];
        for (i, value) in lsf.iter_mut().enumerate() {
            *value = 900 * (i as i16 + 1);
        }
        lsf
    }

    #[test]
    fn weights_are_positive_for_a_flat_spectrum() {
        let bins = [1 << 20; 128];
        for (narrow_band, sr_core) in [(1, 12800), (0, 12800), (0, 16000)] {
            let mut w = [0i16; 16];
            unified_weighting(&bins, 8, &ramp_lsf(), &mut w, narrow_band, 0, sr_core, 16);
            assert!(
                w.iter().all(|&weight| weight > 0),
                "{narrow_band} {sr_core}: {w:?}"
            );
        }
    }

    #[test]
    fn the_unvoiced_table_changes_the_weights() {
        let bins: Vec<i32> = (0..128).map(|i| 1000 + 5000 * i).collect();
        let (mut voiced, mut unvoiced) = ([0i16; 16], [0i16; 16]);
        unified_weighting(&bins, 8, &ramp_lsf(), &mut voiced, 0, 0, 12800, 16);
        unified_weighting(&bins, 8, &ramp_lsf(), &mut unvoiced, 0, 1, 12800, 16);
        assert_ne!(voiced, unvoiced);
    }

    #[test]
    fn an_lsf_past_the_last_bin_does_not_panic() {
        let bins = [5000; 128];
        let mut lsf = ramp_lsf();
        lsf[15] = 16384;
        let mut w = [0i16; 16];
        unified_weighting(&bins, 8, &lsf, &mut w, 0, 0, 12800, 16);
    }
}
