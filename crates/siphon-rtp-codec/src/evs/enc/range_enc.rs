//! TS 26.442 `lib_enc/range_enc_fx.c`: the range coder of the encoder (TS 26.445 §5.3.3.2.1.3).
//!
//! `Overflow` / `Carry`: nothing in this file reads them (the STL `UL_*` operators it uses return
//! their carry explicitly).

use crate::evs::cnst::{IND_RC_END, IND_RC_START};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::range_com::rc_get_bits2;
use crate::evs::com::tools::ul_inverse;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{add, sub};
use crate::itu::stl2009::{
    lshl, lshr, mpy_32_32_uu, norm_ul, ul_add_ns, ul_add_ns_d, ul_and, ul_lshl, ul_lshr,
    ul_mpy_32_32, ul_sub_ns_d,
};

/// `rc_enc_init_fx`: initialise the range coder with a budget of `tot_bits` bits.
pub fn rc_enc_init(st: &mut EncoderState, tot_bits: i16) {
    st.rc_low = 0;
    st.rc_range = 0xffff_ffff;
    st.rc_cache = -1;
    st.rc_carry = 0;
    st.rc_carry_count = 0;
    st.rc_num_bits = 0;
    st.rc_tot_bits = tot_bits;
    st.rc_offset = 0;
}

/// `rc_enc_write_fx`: write `bits` bits of `byte` to the bitstream.
fn rc_enc_write(st: &mut EncoderState, byte: i16, bits: i16) {
    // The reference passes the Word16 on as UWord16.
    push_indice(st, IND_RC_START, byte as u16, bits);
}

/// `rc_enc_shift_fx`: shift a byte out to the bitstream.
fn rc_enc_shift(st: &mut EncoderState) {
    if st.rc_low < 0xff00_0000 || sub(st.rc_carry, 1) == 0 {
        if st.rc_cache >= 0 {
            rc_enc_write(st, add(st.rc_cache, st.rc_carry), 8);
        }
        while st.rc_carry_count > 0 {
            rc_enc_write(st, add(st.rc_carry, 0xff) & 255, 8);
            st.rc_carry_count = sub(st.rc_carry_count, 1);
        }
        // u_extract_l(UL_lshr(low, 24)): the top byte, 0..=255.
        st.rc_cache = ul_lshr(st.rc_low, 24) as i16;
        st.rc_carry = 0;
    } else {
        st.rc_carry_count = add(st.rc_carry_count, 1);
    }
    st.rc_low = ul_lshl(st.rc_low, 8);
}

/// `rc_encode_fx`: encode a symbol of frequency `sym_freq` that starts at `cum_freq` out of `tot`.
pub fn rc_encode(st: &mut EncoderState, cum_freq: u32, sym_freq: u32, tot: u32) {
    let mut exp: i16 = 0;
    let inv_tot = ul_inverse(tot, &mut exp);
    let (tmp, _lsb) = mpy_32_32_uu(st.rc_range, inv_tot); // 0+exp-32
    let r = ul_lshr(tmp, sub(exp, 32)); // exp-32-exp3+32 = 0
    let tmp = ul_mpy_32_32(r, cum_freq);

    let (low, carry) = ul_add_ns(st.rc_low, tmp);
    st.rc_low = low;
    if carry {
        st.rc_carry = 1;
    }

    st.rc_range = ul_mpy_32_32(r, sym_freq);

    while st.rc_range < 1 << 24 {
        st.rc_range = ul_lshl(st.rc_range, 8);
        st.rc_num_bits = add(st.rc_num_bits, 8);
        rc_enc_shift(st);
    }
}

/// `rc_enc_finish_fx`: finalise the range coder and pad the bitstream to `rc_tot_bits`.
pub fn rc_enc_finish(st: &mut EncoderState) {
    let mut bits = add(norm_ul(st.rc_range), 1);
    let mut mask = ul_lshr(0xffff_ffff, bits);

    let (mut val, over1) = ul_add_ns(st.rc_low, mask);
    let (high, over2) = ul_add_ns(st.rc_low, st.rc_range);

    val &= !mask;

    // L_xor(over1, over2) == 0: both carries are 0 or 1.
    if over1 == over2 {
        if ul_add_ns_d(val, mask) >= high {
            bits = add(bits, 1);
            mask = ul_lshr(mask, 1);
            val = ul_and(ul_add_ns_d(st.rc_low, mask), !mask);
        }
        if val < st.rc_low {
            st.rc_carry = 1;
        }
    }

    st.rc_low = val;

    if sub(bits, sub(st.rc_tot_bits, st.rc_num_bits)) > 0 {
        bits = sub(st.rc_tot_bits, st.rc_num_bits);
    }

    st.rc_num_bits = add(st.rc_num_bits, bits);
    while bits > 0 {
        rc_enc_shift(st);
        bits = bits.wrapping_sub(8);
    }
    bits = add(bits, 8);

    if st.rc_carry_count > 0 {
        rc_enc_write(st, add(st.rc_cache, st.rc_carry), 8);

        while st.rc_carry_count > 1 {
            rc_enc_write(st, st.rc_carry.wrapping_add(0xff), 8);
            st.rc_carry_count -= 1;
        }
        rc_enc_write(st, add(st.rc_carry, 0xff) & sub(lshl(1, bits), 1), bits);
    } else {
        rc_enc_write(st, lshr(add(st.rc_cache, st.rc_carry), sub(8, bits)), bits);
    }

    bits = st.rc_num_bits;
    while sub(bits, sub(st.rc_tot_bits, 16)) < 0 {
        rc_enc_write(st, 0, 16);
        bits = add(bits, 16);
    }

    bits = sub(st.rc_tot_bits, bits);
    if bits > 0 {
        rc_enc_write(st, 0, bits);
    }
}

/// `rc_enc_bits_fx`: write the `bits` low bits of `value` raw, if they still fit the budget.
pub fn rc_enc_bits(st: &mut EncoderState, value: u32, bits: i16) {
    if sub(
        add(rc_get_bits2(st.rc_num_bits, st.rc_range), bits),
        st.rc_tot_bits,
    ) <= 0
    {
        st.rc_num_bits = add(st.rc_num_bits, bits);

        if sub(bits, 16) > 0 {
            // u_extract_l: the low 16 bits.
            push_indice(
                st,
                sub(IND_RC_END, st.rc_offset),
                ul_lshr(value, 16) as u16,
                sub(bits, 16),
            );
            st.rc_offset = add(st.rc_offset, 1);
            push_indice(
                st,
                sub(IND_RC_END, st.rc_offset),
                ul_and(value, 0x0000_ffff) as u16,
                16,
            );
            st.rc_offset = add(st.rc_offset, 1);
        } else {
            push_indice(st, sub(IND_RC_END, st.rc_offset), value as u16, bits);
            st.rc_offset = add(st.rc_offset, 1);
        }
    }
}

/// `rc_enc_uniform_fx`: encode `value` out of `tot` values with a uniform distribution.
pub fn rc_enc_uniform(st: &mut EncoderState, value: u32, tot: u32) {
    let mut n = sub(32, norm_ul(ul_sub_ns_d(tot, 1)));

    if sub(n, 8) <= 0 {
        rc_encode(st, value, 1, tot);
    } else {
        n = sub(n, 8);
        rc_encode(st, ul_lshr(value, n), 1, ul_add_ns_d(ul_lshr(tot, n), 1));
        rc_enc_bits(st, ul_and(value, ul_sub_ns_d(ul_lshl(1, n), 1)), n);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        st
    }

    #[test]
    fn init_sets_the_full_range_and_an_empty_cache() {
        let mut st = fresh();
        rc_enc_init(&mut st, 100);
        assert_eq!((st.rc_low, st.rc_range, st.rc_cache), (0, u32::MAX, -1));
        assert_eq!((st.rc_num_bits, st.rc_tot_bits, st.rc_offset), (0, 100, 0));
    }

    #[test]
    fn encoding_a_symbol_narrows_the_range_and_counts_shifted_bits() {
        let mut st = fresh();
        rc_enc_init(&mut st, 64);
        rc_encode(&mut st, 0, 1, 1 << 12);
        assert!(st.rc_range >= 1 << 24);
        assert_eq!(st.rc_num_bits % 8, 0);
        assert!(st.rc_num_bits >= 8);
    }

    #[test]
    fn finish_pads_the_stream_to_the_budget() {
        let mut st = fresh();
        rc_enc_init(&mut st, 48);
        rc_encode(&mut st, 3, 1, 10);
        rc_enc_finish(&mut st);
        assert_eq!(st.nb_bits_tot, 48);
    }

    #[test]
    fn raw_bits_that_do_not_fit_the_budget_are_dropped() {
        let mut st = fresh();
        rc_enc_init(&mut st, 8);
        rc_enc_bits(&mut st, 0xff, 8);
        assert_eq!(st.nb_bits_tot, 0);
        assert_eq!(st.rc_num_bits, 0);
    }
}
