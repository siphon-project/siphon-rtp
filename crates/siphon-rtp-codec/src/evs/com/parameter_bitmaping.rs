//! The `ParamsBitMap` tables of the TNS side information (TS 26.442 `lib_com/rom_com_fx.c`, the
//! `tns*BitMap` family; the types are `lib_com/stat_com.h`) and the encoder's walkers of them
//! (`lib_com/parameter_bitmaping.c`: `GetParameters`, `WriteToBitstream`).
//!
//! The generated ROM cannot carry these tables: each entry holds function pointers, which the ROM
//! export does not translate (`rom/unsupported.txt`). A function pointer here is an enum naming the
//! concrete function the reference table stores, so the mapping stays checkable against the C
//! table (`tests/evs_fn_oracle/enc_params_bit_map.rs`). The writer (`WriteToBitstream`,
//! `GetParameters`) dispatches on these enums, with `ParamSource` standing for the `void *`
//! structure pointer the accessors hand down the tree; the decoder's `evs::com::tns_base` reads the
//! same three trees through its own selector.

use crate::evs::cnst::NPARAMS_MAX;
use crate::evs::com::bitstream::push_next_indice;
use crate::evs::com::tns_base::{
    encode_swbtcx10_tns_filter_coeff, encode_swbtcx20_tns_filter_coeff, encode_tns_filter_order,
    encode_tns_filter_order_swbtcx10, encode_tns_filter_order_swbtcx20,
    encode_wbtcx20_tns_filter_coeff, get_num_of_tns_filters, get_swbtcx10_tns_filter_coeff_bits,
    get_swbtcx20_tns_filter_coeff_bits, get_tns_enabled, get_tns_enabled_single_filter,
    get_tns_filter_coeff, get_tns_filter_order, get_tns_filter_order_bits,
    get_tns_filter_order_bits_swbtcx10, get_tns_filter_order_bits_swbtcx20,
    get_wbtcx20_tns_filter_coeff_bits, STnsData, STnsFilter,
};
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{add, sub};

/// One of the six TNS coders. The reference stores, per table entry, a `GetNumberOfBits`, an
/// `EncodeValue` and a `DecodeValue` function of the same coder: `GetSWBTCX20TnsFilterCoeffBits`,
/// `EncodeSWBTCX20TnsFilterCoeff`, `DecodeSWBTCX20TnsFilterCoeff` are `SwbTcx20FilterCoeff`, and so on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TnsCoder {
    /// `*SWBTCX20TnsFilterCoeff*`
    SwbTcx20FilterCoeff,
    /// `*SWBTCX10TnsFilterCoeff*`
    SwbTcx10FilterCoeff,
    /// `*TnsFilterOrder*SWBTCX20`
    FilterOrderSwbTcx20,
    /// `*TnsFilterOrder*SWBTCX10`
    FilterOrderSwbTcx10,
    /// `*WBTCX20TnsFilterCoeff*`
    WbTcx20FilterCoeff,
    /// `*TnsFilterOrder*` (the WB filter order)
    FilterOrder,
}

impl TnsCoder {
    /// Position in the reference's function lists, as `fn_enc_params_bit_map` numbers them.
    #[must_use]
    pub const fn id(self) -> i32 {
        self as i32
    }
}

/// The `GetParamValue` / `SetParamValue` accessor pair a table entry names (the reference always
/// stores a matching `Get*` and `Set*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TnsAccessor {
    /// `GetTnsEnabled` / `SetTnsEnabled`
    TnsEnabled,
    /// `GetTnsEnabledSingleFilter` / `SetTnsEnabledSingleFilter`
    TnsEnabledSingleFilter,
    /// `GetNumOfTnsFilters` / `SetNumOfTnsFilters`
    NumOfTnsFilters,
    /// `GetTnsFilterOrder` / `SetTnsFilterOrder`
    TnsFilterOrder,
    /// `GetTnsFilterCoeff` / `SetTnsFilterCoeff`
    TnsFilterCoeff,
}

impl TnsAccessor {
    /// Position in the reference's accessor lists, as `fn_enc_params_bit_map` numbers them.
    #[must_use]
    pub const fn id(self) -> i32 {
        self as i32
    }
}

/// `ParamBitMap`: how one parameter maps to the bitstream.
#[derive(Debug, Clone, Copy)]
pub struct ParamBitMap {
    /// `nBits`: fixed width, 0 = use `get_number_of_bits`.
    pub n_bits: i16,
    /// `GetNumberOfBits`, NULL as `None`.
    pub get_number_of_bits: Option<TnsCoder>,
    /// `fZeroAllowed`.
    pub f_zero_allowed: i8,
    /// `GetParamValue` and `SetParamValue`.
    pub accessor: TnsAccessor,
    /// `EncodeValue`, NULL (fixed-width coding) as `None`.
    pub encode_value: Option<TnsCoder>,
    /// `DecodeValue`, NULL as `None`.
    pub decode_value: Option<TnsCoder>,
    /// `pSubParamBitMap`, NULL as `None`.
    pub sub_param_bit_map: Option<&'static ParamsBitMap>,
}

impl ParamBitMap {
    /// The unused entries of a map (the C array is zero-initialised past `nParams`).
    const UNUSED: Self = Self {
        n_bits: 0,
        get_number_of_bits: None,
        f_zero_allowed: 0,
        accessor: TnsAccessor::TnsEnabled,
        encode_value: None,
        decode_value: None,
        sub_param_bit_map: None,
    };
}

/// `ParamsBitMap`: the mapping between a structure's parameters and a bitstream.
#[derive(Debug, Clone, Copy)]
pub struct ParamsBitMap {
    /// `nParams`
    pub n_params: i16,
    /// `params`, `NPARAMS_MAX` entries of which the first `n_params` are used.
    pub params: [ParamBitMap; NPARAMS_MAX as usize],
}

/// A map of one parameter, the other `NPARAMS_MAX - 1` entries unused.
const fn single(entry: ParamBitMap) -> ParamsBitMap {
    let mut params = [ParamBitMap::UNUSED; NPARAMS_MAX as usize];
    params[0] = entry;
    ParamsBitMap {
        n_params: 1,
        params,
    }
}

/// `tnsSWBTCX20FilterCoeffBitMap`: TNS filter coefficients.
pub static TNSSWBTCX20FILTERCOEFFBITMAP: ParamsBitMap = single(ParamBitMap {
    n_bits: 0,
    get_number_of_bits: Some(TnsCoder::SwbTcx20FilterCoeff),
    f_zero_allowed: 1,
    accessor: TnsAccessor::TnsFilterCoeff,
    encode_value: Some(TnsCoder::SwbTcx20FilterCoeff),
    decode_value: Some(TnsCoder::SwbTcx20FilterCoeff),
    sub_param_bit_map: None,
});

/// `tnsSWBTCX10FilterCoeffBitMap`: TNS filter coefficients.
pub static TNSSWBTCX10FILTERCOEFFBITMAP: ParamsBitMap = single(ParamBitMap {
    n_bits: 0,
    get_number_of_bits: Some(TnsCoder::SwbTcx10FilterCoeff),
    f_zero_allowed: 1,
    accessor: TnsAccessor::TnsFilterCoeff,
    encode_value: Some(TnsCoder::SwbTcx10FilterCoeff),
    decode_value: Some(TnsCoder::SwbTcx10FilterCoeff),
    sub_param_bit_map: None,
});

/// `tnsSWBTCX20FilterBitMap`: TNS filter order.
pub static TNSSWBTCX20FILTERBITMAP: ParamsBitMap = single(ParamBitMap {
    n_bits: 0,
    get_number_of_bits: Some(TnsCoder::FilterOrderSwbTcx20),
    f_zero_allowed: 0,
    accessor: TnsAccessor::TnsFilterOrder,
    encode_value: Some(TnsCoder::FilterOrderSwbTcx20),
    decode_value: Some(TnsCoder::FilterOrderSwbTcx20),
    sub_param_bit_map: Some(&TNSSWBTCX20FILTERCOEFFBITMAP),
});

/// `tnsSWBTCX10FilterBitMap`: TNS filter order.
pub static TNSSWBTCX10FILTERBITMAP: ParamsBitMap = single(ParamBitMap {
    n_bits: 0,
    get_number_of_bits: Some(TnsCoder::FilterOrderSwbTcx10),
    f_zero_allowed: 0,
    accessor: TnsAccessor::TnsFilterOrder,
    encode_value: Some(TnsCoder::FilterOrderSwbTcx10),
    decode_value: Some(TnsCoder::FilterOrderSwbTcx10),
    sub_param_bit_map: Some(&TNSSWBTCX10FILTERCOEFFBITMAP),
});

/// `tnsSWBTCX20BitMap`: number of TNS filters.
pub static TNSSWBTCX20BITMAP: ParamsBitMap = single(ParamBitMap {
    n_bits: 1,
    get_number_of_bits: None,
    f_zero_allowed: 0,
    accessor: TnsAccessor::NumOfTnsFilters,
    encode_value: None,
    decode_value: None,
    sub_param_bit_map: Some(&TNSSWBTCX20FILTERBITMAP),
});

/// `tnsEnabledSWBTCX20BitMap`: TNS enabled / disabled, for SWB and FB.
pub static TNSENABLEDSWBTCX20BITMAP: ParamsBitMap = single(ParamBitMap {
    n_bits: 1,
    get_number_of_bits: None,
    f_zero_allowed: 1,
    accessor: TnsAccessor::TnsEnabled,
    encode_value: None,
    decode_value: None,
    sub_param_bit_map: Some(&TNSSWBTCX20BITMAP),
});

/// `tnsSWBTCX10BitMap`: number of TNS filters.
pub static TNSSWBTCX10BITMAP: ParamsBitMap = single(ParamBitMap {
    n_bits: 1,
    get_number_of_bits: None,
    f_zero_allowed: 0,
    accessor: TnsAccessor::NumOfTnsFilters,
    encode_value: None,
    decode_value: None,
    sub_param_bit_map: Some(&TNSSWBTCX10FILTERBITMAP),
});

/// `tnsEnabledSWBTCX10BitMap`: TNS enabled / disabled, for SWB and FB.
pub static TNSENABLEDSWBTCX10BITMAP: ParamsBitMap = single(ParamBitMap {
    n_bits: 1,
    get_number_of_bits: None,
    f_zero_allowed: 1,
    accessor: TnsAccessor::TnsEnabled,
    encode_value: None,
    decode_value: None,
    sub_param_bit_map: Some(&TNSSWBTCX10BITMAP),
});

/// `tnsWBTCX20FilterCoeffBitMap`: TNS filter coefficients.
pub static TNSWBTCX20FILTERCOEFFBITMAP: ParamsBitMap = single(ParamBitMap {
    n_bits: 0,
    get_number_of_bits: Some(TnsCoder::WbTcx20FilterCoeff),
    f_zero_allowed: 1,
    accessor: TnsAccessor::TnsFilterCoeff,
    encode_value: Some(TnsCoder::WbTcx20FilterCoeff),
    decode_value: Some(TnsCoder::WbTcx20FilterCoeff),
    sub_param_bit_map: None,
});

/// `tnsWBTCX20FilterBitMap`: TNS filter order.
pub static TNSWBTCX20FILTERBITMAP: ParamsBitMap = single(ParamBitMap {
    n_bits: 0,
    get_number_of_bits: Some(TnsCoder::FilterOrder),
    f_zero_allowed: 0,
    accessor: TnsAccessor::TnsFilterOrder,
    encode_value: Some(TnsCoder::FilterOrder),
    decode_value: Some(TnsCoder::FilterOrder),
    sub_param_bit_map: Some(&TNSWBTCX20FILTERCOEFFBITMAP),
});

/// `tnsEnabledWBTCX20BitMap`: TNS enabled / disabled, for WB.
pub static TNSENABLEDWBTCX20BITMAP: ParamsBitMap = single(ParamBitMap {
    n_bits: 1,
    get_number_of_bits: None,
    f_zero_allowed: 1,
    accessor: TnsAccessor::TnsEnabledSingleFilter,
    encode_value: None,
    decode_value: None,
    sub_param_bit_map: Some(&TNSWBTCX20FILTERBITMAP),
});

/// Every table, in the order `fn_enc_params_bit_map` numbers them.
pub static TABLES: [&ParamsBitMap; 11] = [
    &TNSSWBTCX20FILTERCOEFFBITMAP,
    &TNSSWBTCX10FILTERCOEFFBITMAP,
    &TNSSWBTCX20FILTERBITMAP,
    &TNSSWBTCX10FILTERBITMAP,
    &TNSSWBTCX20BITMAP,
    &TNSENABLEDSWBTCX20BITMAP,
    &TNSSWBTCX10BITMAP,
    &TNSENABLEDSWBTCX10BITMAP,
    &TNSWBTCX20FILTERCOEFFBITMAP,
    &TNSWBTCX20FILTERBITMAP,
    &TNSENABLEDWBTCX20BITMAP,
];

/// The position of `map` in [`TABLES`], as the oracle numbers sub maps (-1 for NULL).
#[must_use]
pub fn table_id(map: Option<&'static ParamsBitMap>) -> i32 {
    map.map_or(-1, |map| {
        TABLES
            .iter()
            .position(|table| std::ptr::eq(*table, map))
            .map_or(-2, |index| index as i32)
    })
}

/// What the reference's `void const *pParameter` points at while a map is walked: the
/// structure the accessor of the current map reads. `GetParameters` hands the sub structure an
/// accessor returns (NULL keeps the current one) to the sub map.
#[derive(Debug, Clone, Copy)]
pub enum ParamSource<'a> {
    /// An array of `STnsData`
    Data(&'a [STnsData]),
    /// An array of `STnsFilter`
    Filters(&'a [STnsFilter]),
    /// The `Word16` coefficient indices of one filter
    Coefficients(&'a [i16]),
}

/// `GetNumberOfBits` of `coder`: the width of `value` as `coder` codes it.
fn coder_number_of_bits(coder: TnsCoder, value: i16, index: i16) -> i16 {
    match coder {
        TnsCoder::SwbTcx20FilterCoeff => get_swbtcx20_tns_filter_coeff_bits(value, index),
        TnsCoder::SwbTcx10FilterCoeff => get_swbtcx10_tns_filter_coeff_bits(value, index),
        TnsCoder::FilterOrderSwbTcx20 => get_tns_filter_order_bits_swbtcx20(value, index),
        TnsCoder::FilterOrderSwbTcx10 => get_tns_filter_order_bits_swbtcx10(value, index),
        TnsCoder::WbTcx20FilterCoeff => get_wbtcx20_tns_filter_coeff_bits(value, index),
        TnsCoder::FilterOrder => get_tns_filter_order_bits(value, index),
    }
}

/// `EncodeValue` of `coder`: the code of `value`.
fn coder_encode_value(coder: TnsCoder, value: i16, index: i16) -> i16 {
    match coder {
        TnsCoder::SwbTcx20FilterCoeff => encode_swbtcx20_tns_filter_coeff(value, index),
        TnsCoder::SwbTcx10FilterCoeff => encode_swbtcx10_tns_filter_coeff(value, index),
        TnsCoder::FilterOrderSwbTcx20 => encode_tns_filter_order_swbtcx20(value, index),
        TnsCoder::FilterOrderSwbTcx10 => encode_tns_filter_order_swbtcx10(value, index),
        TnsCoder::WbTcx20FilterCoeff => encode_wbtcx20_tns_filter_coeff(value, index),
        TnsCoder::FilterOrder => encode_tns_filter_order(value, index),
    }
}

/// `GetParamValue` of `accessor` applied to `source`: the value and the sub structure to hand to
/// the sub map (`None` for the reference's NULL). A source of the wrong kind never happens with
/// the tables above; it reads as value 0.
fn get_param_value<'a>(
    accessor: TnsAccessor,
    source: ParamSource<'a>,
    index: i16,
) -> (i16, Option<ParamSource<'a>>) {
    match (accessor, source) {
        (TnsAccessor::TnsEnabled, ParamSource::Data(data)) => (get_tns_enabled(data, index), None),
        (TnsAccessor::TnsEnabledSingleFilter, ParamSource::Data(data)) => {
            get_tns_enabled_single_filter(data, index).map_or((0, None), |(value, filters)| {
                (value, Some(ParamSource::Filters(filters)))
            })
        }
        (TnsAccessor::NumOfTnsFilters, ParamSource::Data(data)) => {
            get_num_of_tns_filters(data, index).map_or((0, None), |(value, filters)| {
                (value, Some(ParamSource::Filters(filters)))
            })
        }
        (TnsAccessor::TnsFilterOrder, ParamSource::Filters(filters)) => {
            get_tns_filter_order(filters, index).map_or((0, None), |(value, coefficients)| {
                (value, Some(ParamSource::Coefficients(coefficients)))
            })
        }
        (TnsAccessor::TnsFilterCoeff, ParamSource::Coefficients(coefficients)) => {
            (get_tns_filter_coeff(coefficients, index), None)
        }
        _ => (0, None),
    }
}

/// `*(*pStream)++ = value`: store `value` at `stream[*at]` and advance (a slot past the end is
/// skipped; the reference writes into a buffer sized for the largest TNS side information).
fn put_stream(stream: &mut [i16], at: &mut usize, value: i16) {
    if let Some(slot) = stream.get_mut(*at) {
        *slot = value;
    }
    *at += 1;
}

/// `GetParameters`: walk `params_bit_map` over `n_array_length` elements of `parameter` and
/// write the values of the parameters it names into `stream` from `*at` on (a value is stored
/// shifted down by one where the table codes neither zero nor a code word), counting the
/// parameters in `*size` and their bits in `*bits`.
pub fn get_parameters(
    params_bit_map: &ParamsBitMap,
    n_array_length: i16,
    parameter: ParamSource<'_>,
    stream: &mut [i16],
    at: &mut usize,
    size: &mut i16,
    bits: &mut i16,
) {
    let n_params = params_bit_map.n_params;

    for index in 0..n_array_length.max(0) {
        for param in params_bit_map.params.iter().take(n_params.max(0) as usize) {
            let (value, sub_structure) = get_param_value(param.accessor, parameter, index);

            // If a function for encoding/decoding value is defined than it should take care of 0
            if param.f_zero_allowed != 0 || param.encode_value.is_some() {
                put_stream(stream, at, value);
            } else {
                put_stream(stream, at, sub(value, 1));
            }

            *size = add(*size, 1);

            if param.n_bits != 0 {
                *bits = add(*bits, param.n_bits);
            } else {
                let coder_bits = param
                    .get_number_of_bits
                    .map_or(0, |coder| coder_number_of_bits(coder, value, index));
                *bits = add(*bits, coder_bits);
            }

            if let Some(sub_map) = param.sub_param_bit_map {
                if value > 0 {
                    get_parameters(
                        sub_map,
                        value,
                        sub_structure.unwrap_or(parameter),
                        stream,
                        at,
                        size,
                        bits,
                    );
                }
            }
        }
    }
}

/// `WriteToBitstream`: walk `params_bit_map` over `n_array_length` elements, taking the
/// parameters from `stream` (as [`get_parameters`] stored them) from `*at` on, and push each as
/// an indice of its width (a fixed `n_bits`, or the coder's `GetNumberOfBits`) coded by its
/// `EncodeValue` (or as it is), counting the parameters in `*size` and the bits in `*bits`.
pub fn write_to_bitstream(
    params_bit_map: &ParamsBitMap,
    n_array_length: i16,
    stream: &[i16],
    at: &mut usize,
    size: &mut i16,
    st: &mut EncoderState,
    bits: &mut i16,
) {
    let n_params = params_bit_map.n_params;
    let read_stream = |at: usize| stream.get(at).copied().unwrap_or(0);

    for index in 0..n_array_length.max(0) {
        for param in params_bit_map.params.iter().take(n_params.max(0) as usize) {
            // If a function for encoding/decoding value is defined than it should take care of 0
            let mut n_bits = param.n_bits;
            if param.n_bits == 0 {
                n_bits = param.get_number_of_bits.map_or(0, |coder| {
                    coder_number_of_bits(coder, read_stream(*at), index)
                });
            }

            let f_shift_value = param.f_zero_allowed == 0 && param.encode_value.is_none();

            // PutIntoBitstream
            let mut value = read_stream(*at);
            *at += 1;
            let coded_value = match param.encode_value {
                Some(coder) => coder_encode_value(coder, value, index),
                None => value, // FixedWidthEncoding
            };
            push_next_indice(st, coded_value as u16, n_bits);

            if f_shift_value {
                value = add(value, 1);
            }

            *size = add(*size, 1);
            *bits = add(*bits, n_bits);

            if let Some(sub_map) = param.sub_param_bit_map {
                if value > 0 {
                    write_to_bitstream(sub_map, value, stream, at, size, st, bits);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_table_has_one_parameter_and_a_known_sub_map() {
        for table in TABLES {
            assert_eq!(table.n_params, 1);
            assert_ne!(table_id(table.params[0].sub_param_bit_map), -2);
        }
    }

    #[test]
    fn the_enabled_maps_chain_down_to_the_filter_coefficients() {
        let mut map = &TNSENABLEDSWBTCX20BITMAP;
        let mut depth = 1;
        while let Some(sub) = map.params[0].sub_param_bit_map {
            map = sub;
            depth += 1;
        }
        assert_eq!(depth, 4);
        assert!(std::ptr::eq(map, &TNSSWBTCX20FILTERCOEFFBITMAP));
    }
}
