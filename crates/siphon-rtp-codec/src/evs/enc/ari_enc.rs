//! The 14-bit arithmetic encoder of the MODE2 core (TS 26.442 `lib_enc/ari_enc.c`; TS 26.445
//! §5.3.3.2.8.1). The IGF scale-factor encoder uses the same routines.
//!
//! The reference's `Overflow` flag is not read anywhere in this file. The bit-stream `ptr` is the
//! reference's expanded bit buffer, one bit in each `i16`; a bit past its end is dropped (the
//! reference would write past the array, which no frame the encoder produces reaches).

use crate::evs::cnst::{ARI_Q1NEW, ARI_Q2NEW, ARI_Q3NEW, ARI_Q4NEW, STAT_BITSNEW};
use crate::evs::com::ari::mul_sbc_14bits;
use crate::evs::enc::state::TastatEnc;
use crate::itu::basic_ops::{add, extract_l, l_add, l_shl, l_shr, l_sub, sub};
use crate::itu::stl2009::{lshl, lshr, mpy_32_16_ss};

/// `ari_copy_states`: copy the coder state.
pub fn ari_copy_states(source: &TastatEnc, dest: &mut TastatEnc) {
    dest.low = source.low;
    dest.high = source.high;
    dest.vobf = source.vobf;
}

/// `ari_start_encoding_14bits`: start ArCo encoding.
pub fn ari_start_encoding_14bits(s: &mut TastatEnc) {
    s.low = 0;
    s.high = ARI_Q4NEW + 1;
    s.vobf = 0;
}

/// `ari_put_bit_plus_follow`: send `bit` and then `bits_to_follow` inverted bits; returns the new
/// bit-stream position.
fn ari_put_bit_plus_follow(ptr: &mut [i16], bp: i16, bits_to_follow: i16, bit: i16) -> i16 {
    let mut bp = bp;
    let mut put = |value: i16, at: &mut i16| {
        if let Some(slot) = usize::try_from(*at).ok().and_then(|at| ptr.get_mut(at)) {
            *slot = value;
        }
        *at = at.wrapping_add(1);
    };
    put(bit, &mut bp); // send initially a zero or one
    let inverted = bit ^ 1; // invert bit to send
    let mut remaining = bits_to_follow;
    while remaining > 0 {
        put(inverted, &mut bp); // send inverted bit
        remaining -= 1;
    }
    bp
}

/// `ari_done_encoding_14bits`: finish ArCo encoding; returns the new bit-stream position.
#[must_use]
pub fn ari_done_encoding_14bits(ptr: &mut [i16], bp: i16, s: &TastatEnc) -> i16 {
    let mut bit = 0;
    if l_sub(s.low, i32::from(ARI_Q1NEW)) >= 0 {
        bit ^= 1;
    }
    ari_put_bit_plus_follow(ptr, bp, add(s.vobf, 1), bit)
}

/// The renormalisation loop shared by the two encode routines: emit or defer bits while the
/// interval sits in one half or the middle half of the range. Returns the new bit position and
/// leaves `low`, `high` and `bits_to_follow` updated. `limit` is the loop's exit test (`None` for
/// the fixed `0x7FFF` iterations of `ari_encode_14bits_ext`).
fn renormalise(
    ptr: &mut [i16],
    mut bp: i16,
    s: &mut TastatEnc,
    mut high: i32,
    mut low: i32,
    mut bits_to_follow: i16,
    mut keep_going: impl FnMut(i16, i16) -> bool,
) -> i16 {
    while keep_going(bp, bits_to_follow) {
        if l_sub(high, ARI_Q2NEW) <= 0 {
            bp = ari_put_bit_plus_follow(ptr, bp, bits_to_follow, 0);
            bits_to_follow = 0;
        } else if l_sub(low, ARI_Q2NEW) >= 0 {
            bp = ari_put_bit_plus_follow(ptr, bp, bits_to_follow, 1);
            bits_to_follow = 0;
            low = l_sub(low, ARI_Q2NEW);
            high = l_sub(high, ARI_Q2NEW); // Subtract offset to top.
        } else if l_sub(low, i32::from(ARI_Q1NEW)) >= 0 && l_sub(high, ARI_Q3NEW) <= 0 {
            // Output an opposite bit later if in middle half.
            bits_to_follow = add(bits_to_follow, 1);
            low = l_sub(low, i32::from(ARI_Q1NEW)); // Subtract offset to middle
            high = l_sub(high, i32::from(ARI_Q1NEW));
        } else {
            break; // Otherwise exit loop.
        }
        low = l_add(low, low);
        high = l_add(high, high); // Scale up code range.
    }
    s.low = low;
    s.high = high;
    s.vobf = bits_to_follow;
    bp
}

/// `ari_encode_14bits_ext`: encode `symbol` with the cumulative frequencies `cum_freq` (the
/// reference's `UWord16` table; the ROM stores it as `i16`), the extended probability tables
/// needing fewer branches. Returns the new bit-stream position.
#[must_use]
pub fn ari_encode_14bits_ext<T: Copy + Into<i32>>(
    ptr: &mut [i16],
    bp: i16,
    s: &mut TastatEnc,
    symbol: i32,
    cum_freq: &[T],
) -> i16 {
    let frequency = |index: i32| -> i16 {
        usize::try_from(index)
            .ok()
            .and_then(|index| cum_freq.get(index))
            // a `UWord16` table entry passed as `Word16` wraps, as in the reference
            .map_or(0, |entry| Into::<i32>::into(*entry) as i16)
    };
    let mut high = l_add(s.high, 0);
    let mut low = l_add(s.low, 0);
    let mut range = l_sub(high, low);

    let l_temp1 = l_shl(range, 15 - STAT_BITSNEW);
    let (l_temp2, _) = mpy_32_16_ss(l_temp1, frequency(symbol.wrapping_add(1)));
    if symbol != 0 {
        // when symbol is 0, range remains unchanged
        range = mpy_32_16_ss(l_temp1, frequency(symbol)).0;
    }
    high = l_add(low, range);
    low = l_add(low, l_temp2);

    let bits_to_follow = s.vobf;
    let mut iterations: i16 = 0;
    renormalise(ptr, bp, s, high, low, bits_to_follow, |_, _| {
        let go = iterations < 0x7FFF;
        iterations = iterations.wrapping_add(1);
        go
    })
}

/// `ari_encode_overflow`: no range is left (`high - 1 <= low`).
#[must_use]
pub fn ari_encode_overflow(s: &TastatEnc) -> bool {
    l_sub(l_sub(s.high, 1), s.low) <= 0
}

/// `ari_encode_14bits_high_low`: encode the interval `[low, high)` while more than 16 bits fit.
fn ari_encode_14bits_high_low(
    ptr: &mut [i16],
    bp: i16,
    bits: i16,
    s: &mut TastatEnc,
    high: i32,
    low: i32,
) -> i16 {
    let bits_to_follow = s.vobf;
    // while there are more than 16 bits left
    let tmp = sub(16, bits);
    renormalise(
        ptr,
        bp,
        s,
        high,
        low,
        bits_to_follow,
        |bp, bits_to_follow| add(add(bp, bits_to_follow), tmp) < 0,
    )
}

/// `ari_encode_14bits_range`: encode a cumulative frequency interval.
#[must_use]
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
#[must_use]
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

/// `ari_done_cbr_encoding_14bits`: finish up encoding in CBR mode.
#[must_use]
pub fn ari_done_cbr_encoding_14bits(ptr: &mut [i16], bp: i16, bits: i16, s: &mut TastatEnc) -> i16 {
    let mut bp = bp;
    let tmp = sub(bits, 16);
    while sub(sub(tmp, bp), s.vobf) > 0 {
        bp = ari_encode_14bits_sign(ptr, bp, bits, s, 0);
    }

    let mut high = extract_l(l_sub(s.high, 1));

    bp = ari_put_bit_plus_follow(ptr, bp, s.vobf, lshr(high, 15));
    high = lshl(high, 1);

    let tmp = 15.min(sub(bits, bp));
    for _ in 0..tmp {
        if let Some(slot) = usize::try_from(bp).ok().and_then(|at| ptr.get_mut(at)) {
            *slot = lshr(high, 15);
        }
        bp = bp.wrapping_add(1);
        high = lshl(high, 1);
    }
    bp
}
