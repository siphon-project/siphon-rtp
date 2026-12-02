//! TS 26.442 `lib_enc/igf_scf_enc.c`: the IGF scale-factor arithmetic encoder.
//!
//! The reference's `Overflow` and `Carry` flags are not read anywhere in this file.

use crate::evs::cnst::{
    BITBUFSIZE, IGF_CTX_COUNT, IGF_CTX_OFFSET, IGF_MAX_ENC_SEPARATE, IGF_MIN_ENC_SEPARATE,
    IGF_SYMBOLS_IN_TABLE,
};
use crate::evs::com::bitstream::IndiceSink;
use crate::evs::com::igf_base::{igf_common_funcs_igf_get_cf_tables, IgfCfTables};
use crate::evs::enc::ari_enc::{
    ari_done_encoding_14bits, ari_encode_14bits_ext, ari_encode_14bits_sign,
    ari_start_encoding_14bits,
};
use crate::evs::enc::state::IgfscfencInstance;
use crate::itu::basic_ops::{abs_s, add, negate, shr, sub};
use crate::itu::stl2009::l_mac0;

/// `IGFSCFEncoderOpen`: initialise the SCF encoder of a bit rate and bandwidth mode.
pub fn igf_scf_encoder_open(
    h_public_data: &mut IgfscfencInstance,
    scf_count_long_block: i16,
    bit_rate: i32,
    mode: i16,
    rf_mode: i16,
) {
    h_public_data.ptr_bit_index = 0;
    h_public_data.bit_count = 0;
    h_public_data.t_save = 0;
    h_public_data.context_saved = 0;
    h_public_data.ac_state.low = 0;
    h_public_data.ac_state.high = 0;
    h_public_data.ac_state.vobf = 0;
    h_public_data.prev.fill(0);
    h_public_data.prev_save.fill(0);
    h_public_data.scf_count_long_block = scf_count_long_block;
    h_public_data.t = 0;

    // The reference's out-pointers keep their value when the bit rate has no tables.
    let mut tables = IgfCfTables {
        cf_se00: h_public_data.cf_se00,
        cf_se01: h_public_data.cf_se01,
        cf_off_se01: h_public_data.cf_off_se01,
        cf_se02: h_public_data.cf_se02,
        cf_off_se02: h_public_data.cf_off_se02,
        cf_se10: h_public_data.cf_se10,
        cf_off_se10: h_public_data.cf_off_se10,
        cf_se11: h_public_data.cf_se11,
        cf_off_se11: h_public_data.cf_off_se11,
    };
    igf_common_funcs_igf_get_cf_tables(bit_rate, mode, rf_mode, &mut tables);
    h_public_data.cf_se00 = tables.cf_se00;
    h_public_data.cf_se01 = tables.cf_se01;
    h_public_data.cf_off_se01 = tables.cf_off_se01;
    h_public_data.cf_se02 = tables.cf_se02;
    h_public_data.cf_off_se02 = tables.cf_off_se02;
    h_public_data.cf_se10 = tables.cf_se10;
    h_public_data.cf_off_se10 = tables.cf_off_se10;
    h_public_data.cf_se11 = tables.cf_se11;
    h_public_data.cf_off_se11 = tables.cf_off_se11;
}

/// `quant_ctx`: limit a context value to `+-IGF_CTX_OFFSET` (..., -4, -3, -2, -1, 0, 1, 2, 3, 4,
/// ... become -3, -3, -2, -1, 0, 1, 2, 3, 3, ...).
fn quant_ctx(ctx: i16) -> i16 {
    // limit the absolute value to IGF_CTX_OFFSET
    let result = abs_s(ctx).min(IGF_CTX_OFFSET);
    // add the sign back, if needed
    if ctx < 0 {
        negate(result)
    } else {
        result
    }
}

/// `arith_encode_bits`: encode the `n_bits` low bits of `x` (MSB first) with equal probabilities.
fn arith_encode_bits(h_private_data: &mut IgfscfencInstance, ptr: &mut [i16], x: i16, n_bits: i16) {
    let mut i = n_bits - 1; // nBits > 0
    while i >= 0 {
        let bit = shr(x, i) & 1;
        h_private_data.ptr_bit_index = ari_encode_14bits_sign(
            ptr,
            h_private_data.ptr_bit_index,
            32767, // disable the bit count limitation
            &mut h_private_data.ac_state,
            bit,
        );
        i -= 1;
    }
}

/// `arith_encode_residual`: encode the residual `x` with the cumulative frequency table, the
/// tails of the distribution as an escape code and raw bits.
fn arith_encode_residual(
    h_private_data: &mut IgfscfencInstance,
    ptr: &mut [i16],
    x: i16,
    cumulative_frequency_table: &[i16],
    table_offset: i16,
) {
    let mut x = add(x, table_offset);

    if sub(x, IGF_MIN_ENC_SEPARATE) >= 0 && sub(x, IGF_MAX_ENC_SEPARATE) <= 0 {
        x = sub(x, IGF_MIN_ENC_SEPARATE - 1); // (x - IGF_MIN_ENC_SEPARATE) + 1
                                              // encode one of the IGF_SYMBOLS_IN_TABLE == 27 alphabet symbols using the new raw AC function
        h_private_data.ptr_bit_index = ari_encode_14bits_ext(
            ptr,
            h_private_data.ptr_bit_index,
            &mut h_private_data.ac_state,
            i32::from(x),
            cumulative_frequency_table,
        );
        return;
    }

    let extra;
    if sub(x, IGF_MIN_ENC_SEPARATE) < 0 {
        // send escape code 0 to indicate x <= IGF_MIN_ENC_SEPARATE - 1
        extra = sub(IGF_MIN_ENC_SEPARATE - 1, x);
        h_private_data.ptr_bit_index = ari_encode_14bits_ext(
            ptr,
            h_private_data.ptr_bit_index,
            &mut h_private_data.ac_state,
            0,
            cumulative_frequency_table,
        );
    } else {
        // x > IGF_MAX_ENC_SEPARATE: send escape code (IGF_SYMBOLS_IN_TABLE - 1) to indicate
        // x >= IGF_MAX_ENC_SEPARATE + 1
        extra = sub(x, IGF_MAX_ENC_SEPARATE + 1);
        h_private_data.ptr_bit_index = ari_encode_14bits_ext(
            ptr,
            h_private_data.ptr_bit_index,
            &mut h_private_data.ac_state,
            i32::from(IGF_SYMBOLS_IN_TABLE - 1),
            cumulative_frequency_table,
        );
    }

    // encode one of the tails of the distribution
    let extra_tmp = sub(extra, 15);
    if extra_tmp < 0 {
        // encode extra with 4 bits if extra < 15
        arith_encode_bits(h_private_data, ptr, extra, 4);
    } else {
        // extra >= 15: send escape code 15 to indicate extra >= 15
        arith_encode_bits(h_private_data, ptr, 15, 4);

        let extra_safety = sub(extra_tmp, 63);
        if extra_safety < 0 {
            // encode additional extra with 6 bits
            arith_encode_bits(h_private_data, ptr, extra_tmp, 6);
        } else {
            // extra_tmp >= 63: encode safety extra with 7 bits
            arith_encode_bits(h_private_data, ptr, extra_safety, 7);
        }
    }
}

/// The table `base` entries into `table` (the reference's `table + base` pointer); empty past the
/// end, where the reference would read out of bounds (no bit rate the encoder runs at does).
fn tail(table: &'static [i16], base: i32) -> &'static [i16] {
    usize::try_from(base)
        .ok()
        .and_then(|base| table.get(base..))
        .unwrap_or(&[])
}

/// An entry of an offsets table, 0 past its end (an out-of-bounds read of the reference).
fn offset_at(table: &[i16], index: i32) -> i16 {
    usize::try_from(index)
        .ok()
        .and_then(|index| table.get(index))
        .copied()
        .unwrap_or(0)
}

/// `encode_sfe_vector`: encode the quantised SCF energies `x[..length]`, predicted from the
/// previous vector `prev_x` (when `t == 1`) and the neighbours in the same one.
///
/// ```text
///    f
///    ^
///    |  d a x
///    |    c b
///    |      e  --> t
/// ```
fn encode_sfe_vector(
    h_private_data: &mut IgfscfencInstance,
    ptr: &mut [i16],
    t: i16,
    prev_x: &[i16],
    x: &[i16],
    length: i16,
) {
    let (cf_se00, cf_se01, cf_se02, cf_se10, cf_se11) = (
        h_private_data.cf_se00,
        h_private_data.cf_se01,
        h_private_data.cf_se02,
        h_private_data.cf_se10,
        h_private_data.cf_se11,
    );
    let (cf_off_se02, cf_off_se11) = (h_private_data.cf_off_se02, h_private_data.cf_off_se11);
    let symbols = i32::from(IGF_SYMBOLS_IN_TABLE) + 1;
    let context_count = i32::from(IGF_CTX_COUNT);
    let context_offset = i32::from(IGF_CTX_OFFSET);

    for f in 0..length {
        let at = |values: &[i16], index: i16| values.get(index as usize).copied().unwrap_or(0);
        if t == 0 {
            if f == 0 {
                // (t == 0) && (f == 0)
                // encode one of the IGF_SYMBOLS_IN_TABLE == 27 alphabet symbols using the new raw
                // AC function
                h_private_data.ptr_bit_index = ari_encode_14bits_ext(
                    ptr,
                    h_private_data.ptr_bit_index,
                    &mut h_private_data.ac_state,
                    i32::from(shr(at(x, f), 2)),
                    cf_se00,
                );
                arith_encode_bits(h_private_data, ptr, at(x, f) & 3, 2); // LSBs as 2 bit raw
            } else if sub(f, 1) == 0 {
                // (t == 0) && (f == 1)
                let res = sub(at(x, f), at(x, 0)); // pred = b
                arith_encode_residual(
                    h_private_data,
                    ptr,
                    res,
                    cf_se01,
                    h_private_data.cf_off_se01,
                );
            } else {
                // (t == 0) && (f >= 2)
                let prev_offset = sub(f, 1);
                let res = sub(at(x, f), at(x, prev_offset)); // pred = b
                let ctx = quant_ctx(sub(at(x, prev_offset), at(x, sub(prev_offset, 1)))); // Q(b - e)
                                                                                          // index1 is (IGF_SYMBOLS_IN_TABLE + 1) * (CTX_OFFSET + ctx)
                let index1 = l_mac0(symbols * context_offset, symbols as i16, ctx);
                // index2 is IGF_CTX_OFFSET + ctx
                let index2 = l_mac0(context_offset, 1, ctx);
                arith_encode_residual(
                    h_private_data,
                    ptr,
                    res,
                    tail(cf_se02, index1),
                    offset_at(cf_off_se02, index2),
                );
            }
        } else if f == 0 {
            // (t == 1) && (f == 0)
            let res = sub(at(x, f), at(prev_x, f)); // pred = a
            arith_encode_residual(
                h_private_data,
                ptr,
                res,
                cf_se10,
                h_private_data.cf_off_se10,
            );
        } else {
            // (t == 1) && (f >= 1)
            let prev_offset = sub(f, 1);
            let mut pred = add(at(prev_x, f), at(x, prev_offset));
            pred = sub(pred, at(prev_x, prev_offset)); // pred = a + b - c
            let res = sub(at(x, f), pred);
            let ctx_f = quant_ctx(sub(at(prev_x, f), at(prev_x, prev_offset))); // Q(a - c)
            let ctx_t = quant_ctx(sub(at(x, prev_offset), at(prev_x, prev_offset))); // Q(b - c)
                                                                                     // index1 is (IGF_SYMBOLS_IN_TABLE + 1) * IGF_CTX_COUNT * (IGF_CTX_OFFSET + ctx_t)
                                                                                     // + (IGF_SYMBOLS_IN_TABLE + 1) * (IGF_CTX_OFFSET + ctx_f)
            let mut index1 = l_mac0(
                (symbols * context_count + symbols) * context_offset,
                (symbols * context_count) as i16,
                ctx_t,
            );
            index1 = l_mac0(index1, symbols as i16, ctx_f);
            // index2 is IGF_CTX_COUNT * (IGF_CTX_OFFSET + ctx_t) + (IGF_CTX_OFFSET + ctx_f)
            let mut index2 = l_mac0(
                (context_count + 1) * context_offset,
                context_count as i16,
                ctx_t,
            );
            index2 = l_mac0(index2, 1, ctx_f);
            arith_encode_residual(
                h_private_data,
                ptr,
                res,
                tail(cf_se11, index1),
                offset_at(cf_off_se11, index2),
            );
        }
    }
}

/// `IGFSCFEncoderReset`: reset the internal encoder memory (the context memory).
pub fn igf_scf_encoder_reset(h_public_data: &mut IgfscfencInstance) {
    // reset of coder
    h_public_data.t = 0; // indicate that an independent block follows
                         // we do not need to fill hPublicData->prev with zeros, because when t = 0 no previous
                         // information is used
}

/// `IGFSCFEncoderEncode`: encode the quantised SCF energies `sfe` (the first
/// `scf_count_long_block` entries) and return the next bit offset in the stream. `bit_count` is
/// the offset of the first bit to write. With a `sink` the bits are pushed to the list of
/// indices one by one (the reference's `doRealEncoding` with its encoder state); without one only
/// the number of bits is counted.
pub fn igf_scf_encoder_encode(
    h_public_data: &mut IgfscfencInstance,
    sink: Option<&mut IndiceSink<'_>>,
    bit_count: i16,
    sfe: &[i16],
    indep_flag: i16,
) -> i16 {
    // temporary expanded bit buffer, one bit in each Word16
    let mut ptr = [0i16; BITBUFSIZE as usize];

    // insert data
    h_public_data.ptr_bit_index = 0;
    h_public_data.bit_count = bit_count;
    ari_start_encoding_14bits(&mut h_public_data.ac_state); // start AC encoding

    // check if coder needs a reset and do it if necessary
    if indep_flag != 0 {
        // reset of coder
        igf_scf_encoder_reset(h_public_data);
    }

    let previous = h_public_data.prev;
    encode_sfe_vector(
        h_public_data,
        &mut ptr,
        h_public_data.t,
        &previous,
        sfe,
        h_public_data.scf_count_long_block,
    );

    h_public_data.ptr_bit_index = ari_done_encoding_14bits(
        &mut ptr,
        h_public_data.ptr_bit_index,
        &h_public_data.ac_state,
    ); // finish AC encoding
    h_public_data.bit_count = add(h_public_data.bit_count, h_public_data.ptr_bit_index);

    // advance history
    let count = usize::try_from(h_public_data.scf_count_long_block)
        .unwrap_or(0)
        .min(sfe.len())
        .min(h_public_data.prev.len());
    h_public_data.prev[..count].copy_from_slice(&sfe[..count]);
    h_public_data.t = add(h_public_data.t, 1);

    // copy the bits from the temporary bit buffer, if real encoding is wanted
    if let Some(sink) = sink {
        let written = usize::try_from(h_public_data.ptr_bit_index).unwrap_or(0);
        for &bit in ptr.iter().take(written) {
            sink.push_next_indice(bit as u16, 1);
        }
    }

    // return next bit offset in the stream
    h_public_data.bit_count
}

/// `IGFSCFEncoderSaveContextState`: for a closed loop encoder, the SCF encoder needs to memorize
/// the context.
pub fn igf_scf_encoder_save_context_state(h_public_data: &mut IgfscfencInstance) {
    h_public_data.t_save = h_public_data.t;

    let count = usize::try_from(h_public_data.scf_count_long_block)
        .unwrap_or(0)
        .min(h_public_data.prev.len());
    let (prev, prev_save) = (h_public_data.prev, &mut h_public_data.prev_save);
    prev_save[..count].copy_from_slice(&prev[..count]);
}

/// `IGFSCFEncoderRestoreContextState`: restore what [`igf_scf_encoder_save_context_state`] kept.
pub fn igf_scf_encoder_restore_context_state(h_public_data: &mut IgfscfencInstance) {
    h_public_data.t = h_public_data.t_save;

    let count = usize::try_from(h_public_data.scf_count_long_block)
        .unwrap_or(0)
        .min(h_public_data.prev.len());
    let (prev_save, prev) = (h_public_data.prev_save, &mut h_public_data.prev);
    prev[..count].copy_from_slice(&prev_save[..count]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::IGF_MODE_SWB;

    #[test]
    fn opens_with_the_tables_of_the_bit_rate_and_a_cleared_coder() {
        let mut instance = IgfscfencInstance::zeroed();
        instance.prev.fill(3);
        instance.ac_state.low = 9;
        igf_scf_encoder_open(&mut instance, 12, 24400, IGF_MODE_SWB, 0);
        assert_eq!(instance.scf_count_long_block, 12);
        assert!(instance.prev.iter().all(|&v| v == 0));
        assert_eq!(instance.ac_state.low, 0);
        assert!(!instance.cf_se00.is_empty());
        assert!(!instance.cf_se11.is_empty());
    }

    #[test]
    fn keeps_the_tables_for_a_bit_rate_without_igf() {
        let mut instance = IgfscfencInstance::zeroed();
        igf_scf_encoder_open(&mut instance, 12, 7200, IGF_MODE_SWB, 0);
        assert!(instance.cf_se00.is_empty());
    }
}
