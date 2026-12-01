//! Encoding of the algebraic innovation of one ACELP subframe (TS 26.442
//! `lib_enc/inov_enc_fx.c`; TS 26.445 §5.2.3.1.5).

use crate::evs::cnst::{
    ACELP_11K60, ACELP_12K15, ACELP_12K65, ACELP_13K20, ACELP_14K25, ACELP_15K85, ACELP_18K25,
    ACELP_19K85, ACELP_23K05, ACELP_23K85, ACELP_32K, ACELP_48K, ACELP_6K60, ACELP_8K00,
    ACELP_8K85, FORMANT_SHARPENING_G1, FORMANT_SHARPENING_G1_16K, FORMANT_SHARPENING_G2,
    FORMANT_SHARPENING_G2_16K, INACTIVE, L_FRAME, L_FRAME16K, L_SUBFR, TC_0_0, TC_0_64, TRANSITION,
    WB,
};
use crate::evs::com::bitstream::{bit_alloc_idx, bit_alloc_idx_16khz};
use crate::evs::com::cb_shape::cb_shape;
use crate::evs::com::tools::{scale_sig, set16};
use crate::evs::enc::acelp_enc_util::{e_acelp_conv, e_acelp_toeplitz_mul};
use crate::evs::enc::cod2t32::{acelp_1t64, acelp_2t32};
use crate::evs::enc::cod4t64::acelp_4t64;
use crate::evs::enc::corr_xh::corr_xh;
use crate::evs::enc::enc_acelp::e_acelp_hh_corr;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::updt_tar::updt_tar;
use crate::evs::rom::{FCB_BITS_16KHZ_TBL, FCB_BITS_TBL};
use crate::itu::basic_ops::{add, l_sub, shr, sub};
use crate::itu::stl2009::mac_r;

const SUBFR: usize = L_SUBFR as usize;

/// `table[index]` of a bit-allocation row; 0 past the table (every row the encoder selects is
/// inside its table; the reference would read out of bounds).
fn at(table: &[i16], index: i32) -> i16 {
    usize::try_from(index)
        .ok()
        .and_then(|index| table.get(index))
        .copied()
        .unwrap_or(0)
}

/// `inov_encode_fx`: encode the algebraic innovation of the subframe at `i_subfr`.
///
/// For the AMR-WB IO mode (`opt_amr_wb`) and below 13.2 kbit/s the target `cn` of the codebook
/// search is updated in the residual domain from the adaptive excitation `exc` and `gain_pit`, and
/// `dn` is its correlation with the shaped impulse response `h2`; above, the autocorrelation
/// method is used (`cn` is then the convolution of `xn2`). The search writes `code` (Q9) and the
/// filtered `y2`, the index goes to the list of indices of `st`, and `code` is pitch and formant
/// sharpened at the end. `unbits` accumulates the number of unused bits. Returns the stack
/// pulses (always zero).
pub fn inov_encode(
    st: &mut EncoderState,
    core_brate: i32,
    opt_amr_wb: i16,
    l_frame: i16,
    last_l_frame: i16,
    coder_type: i16,
    bwidth: i16,
    sharp_flag: i16,
    i_subfr: i16,
    tc_subfr: i16,
    p_aq: &[i16],
    gain_pit: i16,
    cn: &mut [i16],
    exc: &[i16],
    h2: &mut [i16],
    tilt_code: i16,
    pt_pitch: i16,
    xn2: &[i16],
    code: &mut [i16],
    y2: &mut [i16],
    unbits: &mut i16,
    shift: i16,
) -> i16 {
    let mut dn = [0i16; SUBFR];
    let mut rw = [0i16; SUBFR];
    let stack_pulses = 0i16;

    let (g1, g2) = if sub(l_frame, L_FRAME) == 0 {
        (FORMANT_SHARPENING_G1, FORMANT_SHARPENING_G2)
    } else {
        (FORMANT_SHARPENING_G1_16K, FORMANT_SHARPENING_G2_16K)
    };
    let pitch_shift = shr(add(pt_pitch, 26), 6);

    // Update target vector for codebook search in residual domain. Preemphasize the impulse
    // response and include fixed-gain pitch contribution into impulse resp. h1[] (pitch
    // sharpening). Correlation between target xn2[] and impulse response h1[].
    let acelpautoc: i16;
    if l_sub(core_brate, i32::from(ACELP_13K20)) > 0 && opt_amr_wb == 0 {
        acelpautoc = 1;

        cb_shape(
            1,
            1,
            0,
            sharp_flag,
            0,
            g1,
            g2,
            p_aq,
            h2,
            tilt_code,
            pitch_shift,
            0,
            &mut st.stl,
        );
        // h2: Q11, Rw: (Rw_e)Q
        e_acelp_hh_corr(h2, &mut rw, L_SUBFR, 3);

        e_acelp_conv(xn2, h2, cn);

        // dn_e -> Rw_e*Q_xn
        e_acelp_toeplitz_mul(&rw, cn, &mut dn, L_SUBFR, 1);
    } else {
        acelpautoc = 0;
        // the target is updated in place: the reference passes `cn` as input and output
        let mut cn_in = [0i16; SUBFR];
        cn_in.copy_from_slice(&cn[..SUBFR]);
        updt_tar(&cn_in, cn, &exc[i_subfr as usize..], gain_pit, L_SUBFR);
        // scaling of cn[] to limit dynamic at 12 bits
        scale_sig(cn, L_SUBFR, shift);

        cb_shape(
            1,
            1,
            0,
            sharp_flag,
            0,
            g1,
            g2,
            p_aq,
            h2,
            tilt_code,
            pitch_shift,
            0,
            &mut st.stl,
        );
        corr_xh(xn2, &mut dn, h2);
    }

    // Set complexity reduction flag to limit the number of iterations in algebraic innovation
    // search
    let mut cmpl_flag = 0i16;
    if sub(l_frame, L_FRAME) == 0 && sub(coder_type, TRANSITION) == 0 {
        if l_sub(core_brate, i32::from(ACELP_8K00)) == 0
            && i_subfr == 0
            && sub(tc_subfr, L_SUBFR) < 0
        {
            cmpl_flag = 3;
        }
        if l_sub(core_brate, i32::from(ACELP_11K60)) == 0
            && ((i_subfr == 0 && sub(tc_subfr, L_SUBFR) < 0)
                || sub(tc_subfr, TC_0_0) == 0
                || (sub(i_subfr, 3 * L_SUBFR) == 0 && sub(tc_subfr, TC_0_64) == 0))
        {
            cmpl_flag = 3;
        }
        if (l_sub(core_brate, i32::from(ACELP_13K20)) == 0
            || l_sub(core_brate, i32::from(ACELP_12K15)) == 0)
            && ((i_subfr == 0 && sub(tc_subfr, L_SUBFR) < 0) || sub(tc_subfr, TC_0_64) <= 0)
        {
            cmpl_flag = 3;
        }
    }

    if sub(l_frame, L_FRAME16K) == 0 {
        if l_sub(core_brate, i32::from(ACELP_32K)) <= 0 {
            cmpl_flag = 4;

            if sub(coder_type, TRANSITION) == 0 && sub(bwidth, WB) > 0 {
                if sub(i_subfr, L_SUBFR) <= 0 {
                    cmpl_flag = sub(cmpl_flag, 1);
                } else {
                    cmpl_flag = sub(cmpl_flag, 2);
                }
            }
        } else if l_sub(core_brate, ACELP_48K) <= 0 {
            cmpl_flag = 3;

            if sub(coder_type, TRANSITION) == 0 {
                if sub(i_subfr, L_SUBFR) <= 0 {
                    cmpl_flag = sub(cmpl_flag, 1);
                } else {
                    cmpl_flag = sub(cmpl_flag, 2);
                }
            }
        } else {
            cmpl_flag = 4;

            if sub(coder_type, TRANSITION) == 0 {
                if sub(i_subfr, L_SUBFR) <= 0 {
                    cmpl_flag = sub(cmpl_flag, 1);
                } else {
                    cmpl_flag = sub(cmpl_flag, 2);
                }
            }

            if sub(coder_type, INACTIVE) == 0 {
                cmpl_flag = 4;
            }
        }
    }

    if sub(l_frame, last_l_frame) != 0
        && l_sub(core_brate, i32::from(ACELP_13K20)) > 0
        && (l_sub(core_brate, i32::from(ACELP_32K)) < 0 || sub(bwidth, WB) == 0)
        && sub(cmpl_flag, 1) > 0
    {
        cmpl_flag = sub(cmpl_flag, 1);
    }

    // Find and encode the algebraic innovation
    set16(y2, 0, L_SUBFR);

    if opt_amr_wb == 0 {
        let n_bits = if sub(l_frame, L_FRAME) == 0 {
            // `TC_SUBFR2IDX_fx(x)` is `add(s_min(3, s_max(0, sub(x, 1))), TC_SUBFR2IDX_16KHZ_fx(x))`
            // and `TC_SUBFR2IDX_16KHZ_fx(x)` is `mac_r(1024L, x, 512)` (lib_com/cnst_fx.h).
            let tc_idx_16k = mac_r(1024, tc_subfr, 512);
            let tc_idx = add(3.min(0.max(sub(tc_subfr, 1))), tc_idx_16k);
            at(
                &FCB_BITS_TBL,
                bit_alloc_idx(core_brate, coder_type, i_subfr, tc_idx),
            )
        } else {
            // L_frame == L_FRAME16k
            let tc_idx_16k = mac_r(1024, tc_subfr, 512);
            at(
                &FCB_BITS_16KHZ_TBL,
                bit_alloc_idx_16khz(core_brate, coder_type, i_subfr, tc_idx_16k),
            )
        };

        if sub(n_bits, 7) == 0 {
            acelp_1t64(st, &dn, h2, code, y2);
        } else if sub(n_bits, 12) == 0 {
            acelp_2t32(st, &dn, h2, code, y2);
        } else {
            let saved = acelp_4t64(
                st, &mut dn, cn, h2, &rw, acelpautoc, code, y2, n_bits, cmpl_flag, opt_amr_wb,
            );
            *unbits = add(*unbits, saved);
        }
    } else if l_sub(core_brate, i32::from(ACELP_6K60)) == 0 {
        acelp_2t32(st, &dn, h2, code, y2);
    } else {
        // 8.85, 12.65, 14.25, 15.85, 18.25, 19.85, 23.05 and 23.85 kbit/s; any other rate searches
        // no innovation (the reference falls through every branch)
        let (n_bits, flag) = if l_sub(core_brate, i32::from(ACELP_8K85)) == 0 {
            (20, cmpl_flag)
        } else if l_sub(core_brate, i32::from(ACELP_12K65)) == 0 {
            (36, cmpl_flag)
        } else if l_sub(core_brate, i32::from(ACELP_14K25)) == 0 {
            (44, cmpl_flag)
        } else if l_sub(core_brate, i32::from(ACELP_15K85)) == 0 {
            (52, cmpl_flag)
        } else if l_sub(core_brate, i32::from(ACELP_18K25)) == 0 {
            (64, cmpl_flag)
        } else if l_sub(core_brate, i32::from(ACELP_19K85)) == 0 {
            (72, cmpl_flag)
        } else if l_sub(core_brate, i32::from(ACELP_23K05)) == 0 {
            (88, cmpl_flag)
        } else if l_sub(core_brate, i32::from(ACELP_23K85)) == 0 {
            (88, 1)
        } else {
            (0, cmpl_flag)
        };
        if n_bits != 0 {
            acelp_4t64(
                st, &mut dn, cn, h2, &rw, acelpautoc, code, y2, n_bits, flag, opt_amr_wb,
            );
        }
    }

    // Pitch sharpening
    cb_shape(
        1,
        1,
        0,
        sharp_flag,
        0,
        g1,
        g2,
        p_aq,
        code,
        tilt_code,
        pitch_shift,
        0,
        &mut st.stl,
    );

    stack_pulses
}
