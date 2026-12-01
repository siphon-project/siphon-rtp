//! TS 26.442 `lib_enc/enc_gen_voic_rf_fx.c`: the channel-aware (RF) partial copy encoder
//! (index reset).

use crate::evs::cnst::{M, MAX_RF_FEC_OFFSET, NB_SUBFR16K, RF_NO_DATA, UNVOICED_CLAS};
use crate::evs::com::tools::set16;
use crate::evs::enc::state::EncoderState;

/// `reset_rf_indices`: clear the partial copy's indices and memories.
pub fn reset_rf_indices(st: &mut EncoderState) {
    // since this function is called every frame this will happen even for a SID frame, hence
    // treating it as GSC frame, i.e no RF encoding
    st.rf_frame_type = 0;
    st.rf_mem_w0 = 0;
    set16(&mut st.rf_clip_var, 0, 6);
    st.rf_tilt_code = 0;
    set16(&mut st.rf_mem_syn2, 0, M);
    st.rf_dm.prev_state = 0;
    st.rf_dm.prev_gain_code = 0;
    st.rf_dm.prev_gain_pit[..6].fill(0);
    st.rf_gc_threshold = 0;
    set16(&mut st.rf_tilt_buf, 0, NB_SUBFR16K);
    st.rf_target_bits = 0;
    st.rf_target_bits_write = 0;
    st.rf_tcxltp_pitch_int_past = st.l_frame;
    st.rf_last_tns_active = 0;
    st.rf_second_last_tns_active = 0;
    st.rf_second_last_core = 0;
    for i in 0..MAX_RF_FEC_OFFSET as usize {
        st.rf_indx_frametype[i] = RF_NO_DATA;
        st.rf_targetbits_buff[i] = 6;
        st.rf_indx_lsf[i][0] = 0;
        st.rf_indx_lsf[i][1] = 0;
        st.rf_indx_lsf[i][2] = 0;
        st.rf_indx_es_pred[i] = 0;
        st.rf_indx_nelp_fid[i] = 0;
        st.rf_indx_nelp_i_g1[i] = 0;
        st.rf_indx_nelp_i_g2[i][0] = 0;
        st.rf_indx_nelp_i_g2[i][1] = 0;
        for j in 0..NB_SUBFR16K as usize {
            st.rf_indx_ltf_mode[i][j] = 0;
            st.rf_indx_pitch[i][j] = 0;
            st.rf_indx_fcb[i][j] = 0;
            st.rf_indx_gain[i][j] = 0;
        }
        st.rf_clas[i] = UNVOICED_CLAS;
        st.rf_gain_tcx[i] = 0;
        st.rf_tcxltp_param[i] = 0;
        st.rf_indx_tbe_gain_fr[i] = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resets_the_partial_copy_to_no_data() {
        let mut st = Box::new(EncoderState::zeroed());
        st.l_frame = 320;
        st.rf_indx_frametype.fill(1);
        st.rf_targetbits_buff.fill(1);
        st.rf_indx_pitch[1][2] = 9;
        reset_rf_indices(&mut st);
        assert!(st.rf_indx_frametype.iter().all(|&t| t == RF_NO_DATA));
        assert!(st.rf_targetbits_buff.iter().all(|&t| t == 6));
        assert_eq!(st.rf_indx_pitch[1][2], 0);
        assert_eq!(st.rf_tcxltp_pitch_int_past, 320);
        assert!(st.rf_clas.iter().all(|&c| c == UNVOICED_CLAS));
    }
}
