//! TS 26.442 `lib_enc/enc_higher_acelp_fx.c`: `gain_quant_fx`, the logarithmic scalar quantiser of
//! the codebook gains of the TC frames and the higher ACELP rates (TS 26.445 §5.2.3.1).
//!
//! `transf_cdbk_enc_fx` and its helper `find_cn_fx` (the transform-domain contribution, ACELP
//! rates above 24.4 kbit/s) are not part of this port: the rates this encoder supports do not
//! reach them, and the callers refuse those rates with `CodecError::Unsupported`.

use crate::evs::basop::{l_extract_lc, mult_32_16};
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::math_op::pow2;
use crate::itu::basic_ops::{
    div_s, extract_l, l_add, l_deposit_h, l_mult, l_shl, l_shr, norm_l, norm_s, round_word, shl,
    shr, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::{l_mac0, msu_r};

/// `gain_quant_fx`: quantise `gain` (Q16, at least 20 is taken) on `bits` bits on a log10 scale
/// between `c_min` (Q14) and `c_max` (Q13). Returns the index; `gain16` is the quantised gain
/// (14-bit exponent form, 16384..32767) with the exponent in `expg`.
pub fn gain_quant(
    gain: i32,
    gain16: &mut i16,
    c_min: i16,
    c_max: i16,
    bits: i16,
    expg: &mut i16,
) -> i16 {
    let levels = shl(1, bits);

    // Prevent gain to be smaller than 0.0003: the log10 would give a high negative value in Q13
    // that overflows (the resulting `index` is not affected).
    let mut l_tmp = gain.max(20);

    // c_min = log10(min); c_mult = (levels-1)/(log10(max)-c_min);
    // tmp = c_mult * (log10(gain) - c_min)
    let mut e_tmp = norm_l(l_tmp);
    let f_tmp = log2_norm_lc(l_shl(l_tmp, e_tmp));
    e_tmp = sub(30 - 16, e_tmp); // Q(min)=16
    l_tmp = mpy_32_16(e_tmp, f_tmp, 9864); // Q16, log10(2) in Q15
    let c_gain = round_word(l_shl(l_tmp, 13)); // Q13

    let tmp1 = msu_r(l_deposit_h(c_max), c_min, 16384); // Q13
    let tmp2 = msu_r(l_deposit_h(c_gain), c_min, 16384); // Q13

    let mut index = if tmp1 != 0 {
        let exp = norm_s(tmp1);
        let frac = div_s(shl(1, sub(14, exp)), tmp1); // Q(15-exp)
        l_tmp = l_mult(tmp2, frac); // Q(30-exp)
        l_tmp = mult_32_16(l_tmp, sub(levels, 1)); // Q(15-exp)
        extract_l(l_shr(
            l_add(l_tmp, i32::from(shr(1 << 14, exp))),
            sub(15, exp),
        ))
    } else {
        l_tmp = l_mult(tmp2, sub(levels, 1)); // Q15
        extract_l(l_shr(l_add(l_tmp, 1 << 14), 15))
    };
    index = index.max(0);
    index = index.min(sub(levels, 1));

    // gain = 10^(index/c_mult + c_min), i.e. with z = index/(levels-1):
    // y = z*log10(max) + (1-z)*log10(min)
    let tmp = div_s(index, sub(levels, 1)); // Q15
    l_tmp = l_mult(tmp, c_max); // Q29
    l_tmp = l_mac0(l_tmp, sub(32767, tmp), c_min); // Q29
    l_tmp = mult_32_16(l_tmp, 27213); // Q27, 3.321928 in Q13
    l_tmp = l_shr(l_tmp, 11); // Q27->Q16
    let (exponent, frac) = l_extract_lc(l_tmp); // exponent, then fraction
    *expg = exponent;
    // 14 as the exponent so that the output of Pow2() is 16384 < Pow2() <= 32767
    *gain16 = extract_l(pow2(14, frac));
    *expg = sub(*expg, 14);
    index
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_extreme_gains_map_to_the_first_and_last_index() {
        let (mut gain16, mut expg) = (0, 0);
        let low = gain_quant(0, &mut gain16, -3635, 13212, 5, &mut expg);
        assert_eq!(low, 0);
        let high = gain_quant(i32::MAX, &mut gain16, -3635, 13212, 5, &mut expg);
        assert_eq!(high, 31);
    }
}
