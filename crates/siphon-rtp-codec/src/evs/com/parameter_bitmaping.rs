//! The `ParamsBitMap` tables of the TNS side information (TS 26.442 `lib_com/rom_com_fx.c`, the
//! `tns*BitMap` family; the types are `lib_com/stat_com.h`).
//!
//! The generated ROM cannot carry these tables: each entry holds function pointers, which the ROM
//! export does not translate (`rom/unsupported.txt`). A function pointer here is an enum naming the
//! concrete function the reference table stores, so the mapping stays checkable against the C
//! table (`tests/evs_fn_oracle/enc_params_bit_map.rs`). The writer (`WriteToBitstream`,
//! `GetParameters`) dispatches on these enums where it is ported; the decoder's
//! `evs::com::tns_base` reads the same three trees through its own selector.

use crate::evs::cnst::NPARAMS_MAX;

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
