//! TS 26.442 `lib_enc/tcx_utils_enc.c` `ProcessIGF`: run the IGF encoder on the frame's spectrum
//! and write its bitstream.
//!
//! `Overflow` and `Carry`: nothing here reads them.

use crate::evs::cnst::{
    ACELP_CORE, IGF_GRID_LB_NORM, IGF_GRID_LB_SHORT, IGF_GRID_LB_TRAN, ITF_MAX_FILTER_ORDER,
};
use crate::evs::com::bitstream::IndiceSink;
use crate::evs::com::tns_base::itf_detect;
use crate::evs::enc::igf_enc::{
    igf_enc_apply_mono, igf_enc_concatenate_bitstream, igf_enc_write_bitstream, BitOffset,
};
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{l_sub, shl, sub};

/// `ProcessIGF`: `st.h_igf_enc` is the reference's `hInstance`. `power_spectrum` is the MDCT^2 +
/// MDST^2 spectrum or its estimate.
#[allow(clippy::too_many_arguments)]
pub fn process_igf(
    st: &mut EncoderState,
    mdct_spectrum: &mut [i32],
    mdct_spectrum_e: i16,
    power_spectrum: &mut [i32],
    power_spectrum_e: i16,
    is_tcx20: i16,
    is_tns_active: i16,
    is_transition: i16,
    frameno: i16,
) {
    let mut is_indep_flag: i16 = 1;
    let igf_grid_idx = if is_transition != 0 && is_tcx20 != 0 {
        IGF_GRID_LB_TRAN
    } else if is_tcx20 != 0 {
        IGF_GRID_LB_NORM
    } else {
        // It is short block
        if sub(frameno, 1) == 0 {
            is_indep_flag = 0;
        }
        IGF_GRID_LB_SHORT
    };

    igf_enc_apply_mono(
        &mut st.h_igf_enc,
        igf_grid_idx,
        st.transient_detection
            .transient_detector
            .b_is_attack_present,
        mdct_spectrum,
        mdct_spectrum_e,
        Some(power_spectrum),
        power_spectrum_e,
        is_tcx20,
        is_tns_active,
        i16::from(st.last_core == ACELP_CORE),
        &mut st.stl,
    );

    {
        let tns_prediction_gain = i32::from(st.h_igf_enc.tns_prediction_gain);
        let start_line = st.h_igf_enc.info_start_line;
        let end_line = st.h_igf_enc.info_stop_line;
        let max_order: i16 = 8;
        let mut a = [0i16; ITF_MAX_FILTER_ORDER as usize + 1];
        let (mut q_a, mut prediction_gain, mut curr_order) = (0i16, 0i16, 0i16);
        itf_detect(
            &st.h_igf_enc.spec_be_igf,
            start_line,
            end_line,
            max_order,
            &mut a,
            &mut q_a,
            &mut prediction_gain,
            &mut curr_order,
            shl(st.h_igf_enc.spec_be_igf_e, 1),
        );
        st.h_igf_enc.flattening_trigger = 0;
        if l_sub(tns_prediction_gain, 9_646_899) < 0 /* 1.15 Q23 */
            && sub(prediction_gain, 147) < 0
        /* 1.15 Q7 */
        {
            st.h_igf_enc.flattening_trigger = 1;
        }
    }

    let bs_start = st.next_ind;
    st.h_igf_enc.info_total_bits_per_frame_written = 0;
    if is_tcx20 != 0 {
        igf_enc_write_bitstream(
            &mut st.h_igf_enc,
            None,
            BitOffset::TotalBitsPerFrameWritten,
            igf_grid_idx,
            is_indep_flag,
        );
    } else {
        let mut sink = IndiceSink::new(&mut st.ind_list, &mut st.next_ind, &mut st.nb_bits_tot);
        igf_enc_write_bitstream(
            &mut st.h_igf_enc,
            Some(&mut sink),
            BitOffset::TotalBitsPerFrameWritten,
            igf_grid_idx,
            is_indep_flag,
        );
    }

    let bs_bits = sub(st.next_ind, bs_start);
    if is_tcx20 == 0 {
        igf_enc_concatenate_bitstream(
            &mut st.h_igf_enc,
            bs_bits,
            &mut st.next_ind,
            &mut st.nb_bits_tot,
            &st.ind_list,
        );
    }
}
