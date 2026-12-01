//! TS 26.442 `lib_enc/igf_scf_enc.c`: the IGF scale-factor arithmetic encoder (opening).

use crate::evs::com::igf_base::{igf_common_funcs_igf_get_cf_tables, IgfCfTables};
use crate::evs::enc::state::IgfscfencInstance;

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
