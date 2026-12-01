//! The hand-ported `ParamsBitMap` tables (`lib_com/rom_com_fx.c`, `tns*BitMap`) against
//! `fn_enc_params_bit_map`, which prints every entry of the C tables with each function pointer
//! as its position in the coder / accessor lists.

use siphon_rtp_codec::evs::com::parameter_bitmaping::{table_id, TABLES};

use crate::common::corpus_sized;

#[test]
fn tns_bit_map_tables_match_the_reference() {
    let Some(cases) = corpus_sized("enc_params_bit_map", "tables", TABLES.len()) else {
        return;
    };
    assert_eq!(cases.len(), TABLES.len());
    for case in &cases {
        let table = TABLES[case.i32("table") as usize];
        assert_eq!(i64::from(table.n_params), case.inputs["n_params"][0]);
        for (index, entry) in table.params[..table.n_params as usize].iter().enumerate() {
            let rust = vec![
                i64::from(entry.n_bits),
                entry
                    .get_number_of_bits
                    .map_or(-1, |coder| i64::from(coder.id())),
                i64::from(entry.f_zero_allowed),
                i64::from(entry.accessor.id()),
                i64::from(entry.accessor.id()),
                entry.encode_value.map_or(-1, |coder| i64::from(coder.id())),
                entry.decode_value.map_or(-1, |coder| i64::from(coder.id())),
                i64::from(table_id(entry.sub_param_bit_map)),
            ];
            assert_eq!(
                rust,
                case.outputs[&format!("entry{index}")],
                "table {} entry {index}: {}",
                case.i32("table"),
                case.line
            );
        }
    }
}
