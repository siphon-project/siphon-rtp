//! `BASOP_util_atan` and `BASOP_util_atan2` (TS 26.442 `lib_com/basop_util.c`).

use super::basop_util_divide3232_uu_1616_scale;
use crate::evs::rom::F_ATAN_EXPAND_RANGE;
use crate::itu::basic_ops::{
    add, div_s, l_abs, l_add, l_deposit_h, l_msu, l_shl, l_sub, mult_r, negate, norm_l, norm_s,
    round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_mult0, mac_r, msu_r};

/// `Q_ATANINP`: `BASOP_util_atan` input Q format.
const Q_ATANINP: i16 = 25;
/// `Q_ATANOUT`: `BASOP_util_atan` output Q format.
const Q_ATANOUT: i16 = 14;
/// `ATI_SF`: input scale level of `BASOP_util_atan` (`(32-1) - Q_ATANINP`).
const ATI_SF: i16 = (32 - 1) - Q_ATANINP;
/// `ATO_SF`: output scale level of `BASOP_util_atan` (`(16-1) - Q_ATANOUT`).
const ATO_SF: i16 = (16 - 1) - Q_ATANOUT;
/// `Q_ATAN2OUT`: `BASOP_util_atan2` output Q format.
const Q_ATAN2OUT: i16 = 13;
/// `AT2O_SF`: output scale level of `BASOP_util_atan2` (`(16-1) - Q_ATAN2OUT`).
const AT2O_SF: i16 = (16 - 1) - Q_ATAN2OUT;
/// `MAXSFTAB` (rom_basop_util.h): the last scale level `f_atan_expand_range` covers.
const MAXSFTAB: i16 = 25;

/// `BASOP_util_atan2`: `atan2(y, x)` in `[-pi, pi]` as Q13, for mantissas `y`, `x` whose
/// exponents differ by `e` (`exp_y - exp_x`).
#[must_use]
pub fn basop_util_atan2(y: i32, x: i32, e: i16) -> i16 {
    if (y | x) == 0 {
        return 0;
    }

    if x == 0 {
        let ret: i16 = 12868; // +EVS_PI/2 Q13
        return if y < 0 { negate(ret) } else { ret };
    }

    // division
    let l_sign = (x ^ y) & i32::MIN;

    let mut sf: i16 = 0;
    let mut q = basop_util_divide3232_uu_1616_scale(l_abs(y), l_abs(x), &mut sf);

    if l_sign < 0 {
        q = negate(q);
    }

    let mut sfo = add(sf, e);

    // atan()
    if sub(sfo, ATI_SF) > 0 {
        // could not calc fixp_atan() here because of input data out of range: give back boundary
        // values
        sfo = sfo.min(MAXSFTAB);

        let boundary = F_ATAN_EXPAND_RANGE[(sub(sfo, ATI_SF) - 1) as usize];
        if q > 0 {
            q = boundary;
        }
        if q < 0 {
            q = -boundary;
        }
    } else {
        // calc of fixp_atan() is possible; input data within range: set q on fixed scale level
        // as desired from fixp_atan()
        let stf = sub(sfo, ATI_SF);

        let mut at = l_deposit_h(q);
        if stf < 0 {
            at = l_shl(at, stf);
        }

        q = basop_util_atan(at); // ATO_SF
    }

    // atan2()
    let mut ret = shr(q, AT2O_SF - ATO_SF); // now AT2O_SF for atan2
    if x < 0 {
        if y >= 0 {
            ret = add(ret, 25736); // EVS_PI Q13
        }
        if y < 0 {
            ret = sub(ret, 25736); // EVS_PI Q13
        }
    }
    ret
}

/// `BASOP_util_atan`: `atan(x)` in `]-pi/2, pi/2[` as Q14 for `x` in `(-64, 64)` as Q25, by a
/// piecewise approximation (56 dB SNR).
#[must_use]
pub fn basop_util_atan(x: i32) -> i16 {
    const P281: i32 = 0x0002_6000; // 0.281 in q19
    const ONEP571: i16 = 0x6487; // 1.571 in q14

    let sign = x < 0;
    let x = l_abs(x);

    // calc of arctan
    let mut result: i16;
    if l_sub(x, 1_509_950) < 0 {
        // 0.045/64.0 Q31
        result = round_word(l_shl(x, 5)); // Q14
    } else if l_sub(x, (1_i32 << Q_ATANINP) - 8_482_560) < 0 {
        let mut xx = round_word(l_shl(x, 6));
        let mut tmp = mult_r(xx, xx); // q15 * q15 - (16-1) = q15
        tmp = mult_r(tmp, 0x1340); // 15 * (ONEBY3P56) q14 - (16-1) = q14
        tmp = add(tmp, 0x4000); // L_shl(1,14) = 524288 : q14 + q14 = q14
        let mut res_e = Q_ATANOUT - 15 + 14 - 16 + 1;
        if sub(xx, tmp) > 0 {
            res_e = add(res_e, 1);
        }
        if sub(xx, tmp) > 0 {
            xx = shr(xx, 1);
        }
        result = div_s(xx, tmp);
        result = msu_r(0, result, shl(-32768, res_e));
    } else if l_sub(x, 42_949_673) < 0 {
        // 1.28/64.0 Q31
        let pi_by_4: i32 = 1_686_629_684 / 2; // pi/4 in q30

        let delta_fix = round_word(l_shl(l_sub(x, 33_554_432), 5)); // 1.0/64.0 Q31 -> q30
        result = round_word(l_sub(
            l_add(pi_by_4, l_msu(0, delta_fix, -16384)),
            l_mult0(delta_fix, delta_fix),
        ));
    } else {
        let exp = sub(norm_l(x), 1);
        let xx = round_word(l_shl(x, exp));
        // q25+exp * q25+exp - (16-1) = q19+2*exp
        let tmp = mac_r(l_shl(P281, shl(exp, 1)), xx, xx); // q19+2*exp + q19+2*exp = q19+2*exp
        let res_e = norm_s(tmp);
        result = div_s(xx, shl(tmp, res_e));
        result = shl(
            result,
            add(add(Q_ATANOUT - Q_ATANINP + 19 - 16 + 1, res_e), exp),
        );
        result = sub(ONEP571, result); // q14 + q14 = q14
    }

    if sign {
        result = negate(result);
    }
    result
}
