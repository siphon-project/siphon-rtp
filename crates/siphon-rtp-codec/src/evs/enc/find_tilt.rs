//! TS 26.442 `lib_enc/find_tilt_fx.c`: the LF/HF energy ratio of the two half-frames
//! (`find_tilt_fx`).
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::{mpy_32_16_r, mult_32_16};
use crate::evs::cnst::{
    BIN4_FX, E_MIN_FX, INT_FS_FX, MODE2, NB, NB_BANDS, QSCALE, TH_COR_FX, TH_D_FX, TH_PIT_FX,
    VOIC_BINS,
};
use crate::evs::com::basop_util::basop_util_divide3232_scale;
use crate::evs::com::tools::mean32;
use crate::itu::basic_ops::{
    add, div_s, extract_h, l_add, l_deposit_h, l_deposit_l, l_mac, l_mult, l_shl, l_shr, l_shr_r,
    l_sub, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::stl2009::l_mac0;

/// `find_tilt_fx`: the LF/HF energy ratio `ee` (Q6) of both half-frames, from the per-band energies
/// `fr_bands` (two half-frames of `NB_BANDS`), the background noise `bckr`, the per-bin low
/// frequency energies `lf_e` and the open-loop pitch / voicing. Also gives the high-frequency
/// energies `hp_e` and updates the long-term LF/HF ratio of the background noise `bckr_tilt_lt`.
#[allow(clippy::too_many_arguments)]
pub fn find_tilt(
    fr_bands: &[i32],
    bckr: &[i32],
    ee: &mut [i32],
    pitch: &[i16],
    voicing: &[i16],
    lf_e: &[i32],
    corr_shift: i16,
    bwidth: i16,
    max_band: i16,
    hp_e: &mut [i32],
    codec_mode: i16,
    q_new: i16,
    bckr_tilt_lt: &mut i32,
    opt_vbr_mode: i16,
) {
    // Initializations
    let scaling = add(q_new, QSCALE);
    let bin;
    let mut pt_bands: usize; // index into fr_bands
    let tmp_e: usize; // index into lf_e
    let pt_bckr: usize; // index into bckr
    let nb_bands: i16;
    if sub(bwidth, NB) != 0 {
        // WB processing
        bin = BIN4_FX;
        pt_bands = 0;
        tmp_e = 0;
        pt_bckr = 0;
        nb_bands = 10;
    } else {
        // NB processing
        bin = add(shl(BIN4_FX, 1), BIN4_FX); // First useful frequency bin ~ 150 Hz
        pt_bands = 1; // Exclude 1st critical band
        tmp_e = 2; // Start at the 3rd bin (150 Hz)
        pt_bckr = 1; // Exclude 1st critical band
        nb_bands = 9;
    }

    // Find spectrum tilt
    let mut pt_e = tmp_e; // Point at the 1st useful element of the per-bin energy vector
    let mut hf_bands: usize = 0;

    // bckr + voicing
    // estimated noise E in first critical bands, up to 1270 Hz
    let lp_bckr = mean32(&bckr[pt_bckr..], nb_bands);
    // estimated noise E in last 2 critical bands
    let mut hp_bckr = l_shr(
        l_add(bckr[(max_band - 1) as usize], bckr[max_band as usize]),
        1,
    );
    if hp_bckr == 0 {
        // Avoid division by zero.
        hp_bckr = l_deposit_l(1);
    }

    let mut e_tmp: i16 = 0;
    let tmp = basop_util_divide3232_scale(lp_bckr, hp_bckr, &mut e_tmp);
    let l_tmp = l_shr_r(l_deposit_h(tmp), sub(15, e_tmp));
    *bckr_tilt_lt = l_add(mpy_32_16_r(*bckr_tilt_lt, 29491), mpy_32_16_r(l_tmp, 3277));

    let mut lp_bckr = lp_bckr;
    if sub(codec_mode, MODE2) == 0 || opt_vbr_mode == 1 {
        lp_bckr = l_add(l_shl(lp_bckr, 1), lp_bckr);
        hp_bckr = l_add(l_shl(hp_bckr, 1), hp_bckr);
    }

    // mean_voi = 0.5 * (voicing[1] + voicing[2]) + corr_shift
    let mut l_tmp = l_mult(voicing[1], 16384);
    l_tmp = l_mac(l_tmp, voicing[2], 16384);
    l_tmp = l_mac(l_tmp, corr_shift, 32767);
    let mean_voi = round_word(l_tmp);

    // f0 = INT_FS_FX / pitch[2]
    e_tmp = norm_s(pitch[2]);
    let mut m_tmp = shl(pitch[2], e_tmp);
    let m_fs = div_s(INT_FS_FX, m_tmp);
    let e_fs = sub(15, e_tmp);
    let f0 = shr(m_fs, sub(e_fs, 4)); // Q4

    for i in 0..2 {
        // averaged E in last 2 critical bands
        let l_tmp = l_add(
            l_shr(fr_bands[hf_bands + (max_band - 1) as usize], 1),
            l_shr(fr_bands[hf_bands + max_band as usize], 1),
        );
        hp_e[i] = l_sub(l_tmp, hp_bckr);
        if opt_vbr_mode == 0 {
            hp_e[i] = hp_e[i].max(l_shl(i32::from(E_MIN_FX), q_new));
        } else {
            hp_e[i] = hp_e[i].max(l_shl(1, scaling));
        }

        let mut lp_e: i32;
        if sub(mean_voi, TH_COR_FX) > 0 && sub(pitch[2], TH_PIT_FX) < 0 {
            // High-pitched voiced frames
            let mut freq = bin;
            let mut m_cnt: i16 = 0;
            lp_e = l_deposit_l(0);
            let mut f1 = add(shr(f0, 1), f0); // Middle between 2 harmonics
            let mut f2 = f0;
            while sub(freq, 20320) <= 0 {
                // End frequency of 10th critical band
                while freq <= f1 {
                    // include only bins sufficiently close to harmonics
                    let tmp = sub(freq, f2);
                    if l_mac0(-(i32::from(TH_D_FX) * i32::from(TH_D_FX)), tmp, tmp) < 0 {
                        // The reference reads lf_E[pt_E] here; a hostile index would run off the
                        // table, in-domain the loop ends inside the 2 * VOIC_BINS entries.
                        let value = lf_e.get(pt_e).copied().unwrap_or(0);
                        lp_e = l_add(value, lp_e);
                        m_cnt = add(m_cnt, 1);
                    }
                    pt_e += 1;
                    freq = freq.wrapping_add(BIN4_FX);
                }
                f1 = add(f1, f0);
                f2 = add(f2, f0);
            }
            // lp_E = lp_E / (float)cnt - lp_bckr
            e_tmp = sub(norm_l(lp_e), 1);
            m_tmp = extract_h(l_shl(lp_e, e_tmp));
            e_tmp = sub(e_tmp, 2); // lf_e divided by 4 in anal_sp
            let e_cnt = norm_s(m_cnt);
            m_cnt = shl(m_cnt, e_cnt);
            m_tmp = div_s(m_tmp, m_cnt);
            e_tmp = sub(e_tmp, e_cnt);
            lp_e = l_sub(l_shr(i32::from(m_tmp), sub(e_tmp, 1)), lp_bckr);

            pt_e = tmp_e + VOIC_BINS as usize; // Update for next half-frame
        } else {
            // Other than high-pitched voiced frames
            // averaged E in first critical bands, up to 1270 Hz
            lp_e = l_sub(mean32(&fr_bands[pt_bands..], nb_bands), lp_bckr);
        }

        if opt_vbr_mode == 0 {
            lp_e = lp_e.max(l_shl(i32::from(E_MIN_FX), q_new));
        } else {
            lp_e = lp_e.max(0);
        }

        // ee[i] = lp_E / hp_E[i]: LF/HF ratio
        if lp_e != 0 && hp_e[i] != 0 {
            e_tmp = sub(norm_l(lp_e), 1);
            m_tmp = extract_h(l_shl(lp_e, e_tmp));
            let e_hpe = norm_l(hp_e[i]);
            let m_hpe = extract_h(l_shl(hp_e[i], e_hpe));
            m_tmp = div_s(m_tmp, m_hpe);
            e_tmp = sub(e_tmp, e_hpe);
            ee[i] = l_shr(i32::from(m_tmp), add(e_tmp, 15 - 6)); // ee in Q6
        } else if lp_e == 0 {
            ee[i] = l_deposit_l(0);
        } else {
            ee[i] = i32::MAX;
        }

        if sub(bwidth, NB) == 0 {
            // For NB input, compensate for the missing bands
            let l_tmp = l_shl(ee[i], 3);
            if l_sub(l_tmp, i32::MAX) == 0 {
                // if Overflow: compute with less precision
                let l_tmp = mult_32_16(ee[i], 24576); // 6/8
                ee[i] = l_shl(l_tmp, 3);
            } else {
                ee[i] = mult_32_16(l_tmp, 24576);
            }
        }

        pt_bands += NB_BANDS as usize; // Update for next half-frame
        hf_bands += NB_BANDS as usize;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flat_wideband_spectrum_gives_equal_half_frame_ratios() {
        let fr_bands = [1 << 20; 40];
        let bckr = [1 << 10; 20];
        let lf_e = [1 << 12; 148];
        let mut ee = [0i32; 2];
        let mut hp_e = [0i32; 2];
        let mut bckr_tilt_lt = 0;
        find_tilt(
            &fr_bands,
            &bckr,
            &mut ee,
            &[100, 100, 100],
            &[0, 0, 0],
            &lf_e,
            0,
            1,
            15,
            &mut hp_e,
            0,
            0,
            &mut bckr_tilt_lt,
            0,
        );
        assert_eq!(ee[0], ee[1]);
        assert!(ee[0] > 0);
        assert_eq!(hp_e[0], hp_e[1]);
    }
}
