//! TS 26.442 `lib_enc/cod_uv.c`: the additional Gaussian excitation of the unvoiced subframes of
//! the LPD (MODE2) encoder (TS 26.445 §5.3.3.1.6) and the correlations its gain coding needs.
//!
//! `Overflow`: nothing here reads it. `Carry`: only through `cb_shape_fx` (see [`gauss_l2`]).

use crate::evs::cnst::{FORMANT_SHARPENING_G2, L_SUBFR};
use crate::evs::com::cb_shape::cb_shape;
use crate::evs::com::tools::{e_util_f_convolve, own_random2, scale_sig};
use crate::evs::enc::enc_acelp::AcelpCbkCorr;
use crate::itu::basic_ops::{l_mac, l_shl, l_shr, norm_l, round_word, sub};
use crate::itu::stl2009::{l_mac0, mac_r, StlFlags};

const SUBFR: usize = L_SUBFR as usize;

/// `gauss_L2`: encode an additional Gaussian excitation for unvoiced subframes and compute the
/// associated correlations for the gain computation. The excitation is white noise (a sum of
/// three uniform draws, the central limit theorem with N = 3 as `own_random2` is not purely
/// uniform) shaped with the LPC derived filter `aq`.
///
/// `h` is the weighted LP filter impulse response (Q14+shift), `y2` the zero-memory filtered
/// code excitation (Q9); writes the excitation `code` (Q9), its zero-memory filtered form `y11`
/// (Q9) and the excitation gain `gain` (Q16, zero), and `y1y1` / `y1y2` of `g_corr`. `gain_pit` is
/// the unquantised gain of the code, which must be zero here (the reference asserts it).
pub fn gauss_l2(
    h: &[i16],
    code: &mut [i16],
    y2: &[i16],
    y11: &mut [i16],
    gain: &mut i32,
    g_corr: &mut AcelpCbkCorr,
    _gain_pit: i16,
    tilt_code: i16,
    aq: &[i16],
    formant_enh_num: i16,
    seed_acelp: &mut i16,
    shift: i16,
    flags: &mut StlFlags,
) {
    // Find new target for the Gaussian codebook

    // Generate white gaussian noise using central limit theorem method
    for value in code.iter_mut().take(SUBFR) {
        *seed_acelp = own_random2(*seed_acelp);
        let mut tmp32 = l_mac(0, *seed_acelp, 1 << 9);

        *seed_acelp = own_random2(*seed_acelp);
        tmp32 = l_mac(tmp32, *seed_acelp, 1 << 9);

        *seed_acelp = own_random2(*seed_acelp);
        *value = mac_r(tmp32, *seed_acelp, 1 << 9);
    }

    // Shape the gaussian excitation
    cb_shape(
        1,
        0,
        0,
        1,
        0,
        formant_enh_num,
        FORMANT_SHARPENING_G2,
        aq,
        code,
        tilt_code,
        0,
        1,
        flags,
    );

    // compute 0s memory weighted synthesis contribution and find gain
    e_util_f_convolve(code, h, y11, L_SUBFR); // y11: Q8+shift
    scale_sig(y11, L_SUBFR, sub(1, shift)); // Q9
    *gain = 0;

    // Update correlations for gains coding
    let mut tmp32 = l_shr(21_474_836, 31 - 18); // 0.01f Q31 -> Q18
    let mut tmp32_2 = l_shr(21_474_836, 31 - 18); // Q18

    for i in 0..SUBFR {
        tmp32 = l_mac0(tmp32, y11[i], y11[i]); // Q18
        tmp32_2 = l_mac0(tmp32_2, y11[i], y2[i]); // Q18
    }

    let mut tmp16 = norm_l(tmp32);
    g_corr.y1y1 = round_word(l_shl(tmp32, tmp16));
    g_corr.y1y1_e = sub(31 - 18, tmp16);

    tmp16 = norm_l(tmp32_2);
    g_corr.y1y2 = round_word(l_shl(tmp32_2, tmp16));
    g_corr.y1y2_e = sub(31 - 18, tmp16);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_excitation_gain_is_zero_and_the_seed_advances_three_draws_a_sample() {
        let h = [0i16; 64];
        let y2 = [0i16; 64];
        let mut code = [0i16; 64];
        let mut y11 = [0i16; 64];
        let mut gain = 123;
        let mut g_corr = AcelpCbkCorr::default();
        let aq = [0i16; 17];
        let mut seed = 21845;
        let mut flags = StlFlags::default();
        gauss_l2(
            &h,
            &mut code,
            &y2,
            &mut y11,
            &mut gain,
            &mut g_corr,
            0,
            0,
            &aq,
            0,
            &mut seed,
            0,
            &mut flags,
        );
        assert_eq!(gain, 0);
        let mut expected = 21845;
        for _ in 0..64 * 3 {
            expected = own_random2(expected);
        }
        assert_eq!(seed, expected);
        // an all-zero impulse response filters the excitation to silence: the correlations are the
        // normalised 0.01 offset only
        assert_eq!(y11, [0i16; 64]);
        assert_eq!(g_corr.y1y1, g_corr.y1y2);
    }
}
