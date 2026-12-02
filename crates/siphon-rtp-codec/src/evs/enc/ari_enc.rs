//! The 14-bit arithmetic encoder of the TCX coder (TS 26.442 `lib_enc/ari_enc.c`;
//! TS 26.445 §5.3.3.2.8).

use crate::evs::cnst::{ARI_Q1NEW, ARI_Q2NEW, ARI_Q3NEW, ARI_Q4NEW, STAT_BITSNEW};
use crate::evs::com::ari::mul_sbc_14bits;
use crate::evs::enc::state::TastatEnc;
use crate::itu::basic_ops::{add, extract_l, l_add, l_shl, l_shr, l_sub, sub};
use crate::itu::stl2009::{lshl, lshr, mpy_32_16_ss};

/// `ari_q1new` .. `ari_q4new` as the `Word32` the comparisons use.
const Q1: i32 = ARI_Q1NEW as i32;
const Q2: i32 = ARI_Q2NEW;
const Q3: i32 = ARI_Q3NEW;
const Q4: i32 = ARI_Q4NEW;

/// `ari_copy_states`: copy the coder state.
pub fn ari_copy_states(source: &TastatEnc, dest: &mut TastatEnc) {
    dest.low = source.low;
    dest.high = source.high;
    dest.vobf = source.vobf;
}

/// `ari_start_encoding_14bits`: reset the coder to the full interval.
pub fn ari_start_encoding_14bits(s: &mut TastatEnc) {
    s.low = 0;
    s.high = Q4 + 1;
    s.vobf = 0;
}

/// `ari_put_bit_plus_follow`: send `bit`, then `bits_to_follow` copies of its inverse; returns the
/// new bit-stream position.
fn ari_put_bit_plus_follow(ptr: &mut [i16], bp: i16, bits_to_follow: i16, bit: i16) -> i16 {
    // The reference asserts bit is 0 or 1.
    let mut bp = bp;
    ptr[bp as usize] = bit; // send initially a zero or one
    bp += 1;
    let bit = bit ^ 1; // invert bit to send
    let mut remaining = bits_to_follow;
    while remaining > 0 {
        ptr[bp as usize] = bit; // send inverted bit
        bp += 1;
        remaining -= 1;
    }
    bp
}

/// `ari_done_encoding_14bits`: flush the coder; returns the bit consumption.
pub fn ari_done_encoding_14bits(ptr: &mut [i16], bp: i16, s: &TastatEnc) -> i16 {
    let mut bit = 0;
    if l_sub(s.low, Q1) >= 0 {
        bit ^= 1;
    }
    ari_put_bit_plus_follow(ptr, bp, add(s.vobf, 1), bit)
}

/// One renormalisation round of the encoders below: the output of a settled top or bottom half,
/// the deferred opposite bit of the middle half, or `None` once the interval needs no scaling.
/// Mutates `low`, `high` and `bits_to_follow` exactly as the reference's loop body does.
fn ari_renormalise_step(
    ptr: &mut [i16],
    bp: &mut i16,
    bits_to_follow: &mut i16,
    low: &mut i32,
    high: &mut i32,
) -> bool {
    if l_sub(*high, Q2) <= 0 {
        *bp = ari_put_bit_plus_follow(ptr, *bp, *bits_to_follow, 0);
        *bits_to_follow = 0;
    } else if l_sub(*low, Q2) >= 0 {
        *bp = ari_put_bit_plus_follow(ptr, *bp, *bits_to_follow, 1);
        *bits_to_follow = 0;
        *low = l_sub(*low, Q2);
        *high = l_sub(*high, Q2); // subtract offset to top
    } else if l_sub(*low, Q1) >= 0 && l_sub(*high, Q3) <= 0 {
        // output an opposite bit later if in middle half
        *bits_to_follow = add(*bits_to_follow, 1);
        *low = l_sub(*low, Q1); // subtract offset to middle
        *high = l_sub(*high, Q1);
    } else {
        return false; // otherwise exit loop
    }
    *low = l_add(*low, *low);
    *high = l_add(*high, *high); // scale up code range
    true
}

/// `ari_encode_14bits_ext`: encode `symbol` with the extended probability table `cum_freq`
/// (fewer branches than the plain coder); returns the new bit-stream position.
pub fn ari_encode_14bits_ext(
    ptr: &mut [i16],
    bp: i16,
    s: &mut TastatEnc,
    symbol: i32,
    cum_freq: &[u16],
) -> i16 {
    let mut bp = bp;
    let mut high = l_add(s.high, 0);
    let mut low = l_add(s.low, 0);
    let mut range = l_sub(high, low);

    let l_temp1 = l_shl(range, 15 - STAT_BITSNEW);
    let (l_temp2, _) = mpy_32_16_ss(l_temp1, cum_freq[(symbol + 1) as usize] as i16);
    if symbol != 0 {
        // when symbol is 0, range remains unchanged
        range = mpy_32_16_ss(l_temp1, cum_freq[symbol as usize] as i16).0;
    }
    high = l_add(low, range);
    low = l_add(low, l_temp2);

    let mut bits_to_follow = s.vobf;

    let mut i = 0i16;
    while i < 0x7FFF {
        if !ari_renormalise_step(ptr, &mut bp, &mut bits_to_follow, &mut low, &mut high) {
            break;
        }
        i += 1;
    }

    s.low = low;
    s.high = high;
    s.vobf = bits_to_follow;

    bp
}

/// `ari_encode_overflow`: whether the interval has collapsed.
#[must_use]
pub fn ari_encode_overflow(s: &TastatEnc) -> i16 {
    i16::from(l_sub(l_sub(s.high, 1), s.low) <= 0)
}

/// `ari_encode_14bits_high_low`: renormalise the interval `[low, high)` while more than 16 bits
/// of the budget `bits` are left, and store it.
fn ari_encode_14bits_high_low(
    ptr: &mut [i16],
    bp: i16,
    bits: i16,
    s: &mut TastatEnc,
    high: i32,
    low: i32,
) -> i16 {
    let (mut bp, mut high, mut low) = (bp, high, low);
    let mut bits_to_follow = s.vobf;

    // while there are more than 16 bits left
    let tmp = sub(16, bits);
    while add(add(bp, bits_to_follow), tmp) < 0 {
        if !ari_renormalise_step(ptr, &mut bp, &mut bits_to_follow, &mut low, &mut high) {
            break;
        }
    }

    s.low = low;
    s.high = high;
    s.vobf = bits_to_follow;

    bp
}

/// `ari_encode_14bits_range`: encode a cumulative frequency interval.
pub fn ari_encode_14bits_range(
    ptr: &mut [i16],
    bp: i16,
    bits: i16,
    s: &mut TastatEnc,
    cum_freq_low: i16,
    cum_freq_high: i16,
) -> i16 {
    let range = l_sub(s.high, s.low);

    let high = l_add(s.low, mul_sbc_14bits(range, cum_freq_high));
    let low = l_add(s.low, mul_sbc_14bits(range, cum_freq_low));

    ari_encode_14bits_high_low(ptr, bp, bits, s, high, low)
}

/// `ari_encode_14bits_sign`: encode a sign with equal probabilities.
pub fn ari_encode_14bits_sign(
    ptr: &mut [i16],
    bp: i16,
    bits: i16,
    s: &mut TastatEnc,
    sign: i16,
) -> i16 {
    let mut high = l_add(s.high, 0);
    let mut low = l_add(s.low, 0);
    let range = l_sub(high, low);

    let l_tmp = l_shr(range, 1);
    if sign != 0 {
        high = l_add(low, l_tmp);
    }
    if sign == 0 {
        low = l_add(low, l_tmp);
    }

    ari_encode_14bits_high_low(ptr, bp, bits, s, high, low)
}

/// `ari_done_cbr_encoding_14bits`: finish up encoding in CBR mode, padding to `bits`.
pub fn ari_done_cbr_encoding_14bits(ptr: &mut [i16], bp: i16, bits: i16, s: &mut TastatEnc) -> i16 {
    let mut bp = bp;
    let tmp = sub(bits, 16);
    while sub(sub(tmp, bp), s.vobf) > 0 {
        bp = ari_encode_14bits_sign(ptr, bp, bits, s, 0);
    }

    let mut high = extract_l(l_sub(s.high, 1));

    bp = ari_put_bit_plus_follow(ptr, bp, s.vobf, lshr(high, 15));
    high = lshl(high, 1);

    let tmp = 15i16.min(sub(bits, bp));
    let mut k = 0;
    while k < tmp {
        ptr[bp as usize] = lshr(high, 15);
        bp += 1;
        high = lshl(high, 1);
        k += 1;
    }

    bp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_sets_the_full_interval() {
        let mut s = TastatEnc::zeroed();
        s.vobf = 3;
        ari_start_encoding_14bits(&mut s);
        assert_eq!((s.low, s.high, s.vobf), (0, 65536, 0));
    }

    #[test]
    fn put_bit_plus_follow_sends_the_bit_then_its_inverse() {
        let mut ptr = [7i16; 8];
        let bp = ari_put_bit_plus_follow(&mut ptr, 1, 3, 1);
        assert_eq!(bp, 5);
        assert_eq!(ptr, [7, 1, 0, 0, 0, 7, 7, 7]);
    }

    #[test]
    fn a_collapsed_interval_overflows() {
        let mut s = TastatEnc::zeroed();
        s.low = 10;
        s.high = 11;
        assert_eq!(ari_encode_overflow(&s), 1);
        s.high = 12;
        assert_eq!(ari_encode_overflow(&s), 0);
    }
}
