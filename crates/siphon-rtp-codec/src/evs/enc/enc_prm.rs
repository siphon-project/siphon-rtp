//! TS 26.442 `lib_enc/enc_prm.c`: the channel-aware (RF) partial copy writer.
//!
//! `enc_prm` and `enc_prm_hm` (the TCX parameter writer) are first executed by the 13.2 kbit/s
//! TCX switch vectors and are not part of this file yet.

use crate::evs::cnst::{
    ACELP_MODE_MAX, RF_TCXFD, RF_TCXTD1, RF_TCXTD2, UNVOICED_CLAS, UNVOICED_TRANSITION,
    VOICED_CLAS, VOICED_TRANSITION,
};
use crate::evs::com::bitstream::push_next_indice;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    ACELP_GAINS_BITS, ACELP_GAINS_MODE, ACELP_LTF_MODE, ACELP_LTP_BITS_SFR, ACELP_LTP_MODE,
    LSF_NUMBITS,
};
use crate::itu::basic_ops::sub;
use crate::CodecError;

// Derived constants of lib_com/cnst_fx.h that the generator does not emit.
const RF_NOPRED: i16 = ACELP_MODE_MAX + 1;
const RF_GENPRED: i16 = ACELP_MODE_MAX + 2;
const RF_NELP: i16 = ACELP_MODE_MAX + 3;

/// `enc_prm_rf`: write the RF partial copy of the frame `fec_offset` frames back (its frame type
/// `rf_frame_type`) into the indice list. The last three bits are always the frame type and the two
/// before it the FEC offset (TS 26.445 §5.8.2).
///
/// Fails when `fec_offset` is outside the 0..=7 range the RF buffers hold or the frame type is
/// not one the partial copy defines; the reference reads out of bounds there.
pub fn enc_prm_rf(
    st: &mut EncoderState,
    rf_frame_type: i16,
    fec_offset: i16,
) -> Result<(), CodecError> {
    let offset = usize::try_from(fec_offset)
        .ok()
        .filter(|&offset| offset < st.rf_indx_frametype.len())
        .ok_or(CodecError::Malformed("RF FEC offset out of range"))?;
    let nb_subfr = st.nb_subfr;

    // partial copy bitstream writing
    if sub(rf_frame_type, RF_TCXFD) >= 0 && sub(rf_frame_type, RF_TCXTD2) <= 0 {
        // TCX frames partial copy write

        // LSF indices
        if sub(rf_frame_type, RF_TCXFD) == 0 {
            for (vq, bits) in LSF_NUMBITS.iter().enumerate() {
                push_next_indice(st, st.rf_indx_lsf[offset][vq] as u16, *bits);
            }
        }

        // classification
        let clas = st.rf_clas[offset];
        let index: u16 = if sub(clas, UNVOICED_CLAS) == 0 {
            0
        } else if sub(clas, VOICED_TRANSITION) == 0 || sub(clas, UNVOICED_TRANSITION) == 0 {
            1
        } else if sub(clas, VOICED_CLAS) == 0 {
            2
        } else {
            3
        };
        push_next_indice(st, index, 2);

        if sub(rf_frame_type, RF_TCXFD) == 0 {
            // TCX global gain = 7 bits
            push_next_indice(st, st.rf_gain_tcx[offset] as u16, 7);
        } else if (sub(rf_frame_type, RF_TCXTD1) == 0 || sub(rf_frame_type, RF_TCXTD2) == 0)
            && st.tcxltp != 0
        {
            // LTP data
            push_next_indice(st, st.rf_tcxltp_param[offset] as u16, 9);
        }
    } else if sub(rf_frame_type, RF_NELP) == 0 {
        // NELP bitstream writing

        // LSF indices
        push_next_indice(st, st.rf_indx_lsf[offset][0] as u16, 8);
        push_next_indice(st, st.rf_indx_lsf[offset][1] as u16, 8);

        // NELP gain indices
        push_next_indice(st, st.rf_indx_nelp_i_g1[offset] as u16, 5);
        push_next_indice(st, st.rf_indx_nelp_i_g2[offset][0] as u16, 6);
        push_next_indice(st, st.rf_indx_nelp_i_g2[offset][1] as u16, 6);

        // NELP filter selection index
        push_next_indice(st, st.rf_indx_nelp_fid[offset] as u16, 2);

        // tbe gainFr
        push_next_indice(st, st.rf_indx_tbe_gain_fr[offset] as u16, 5);
    } else if sub(rf_frame_type, 4) >= 0 {
        // rf_frame_type ALL_PRED: 4, NO_PRED: 5, GEN_PRED: 6
        let frame_type = usize::try_from(rf_frame_type)
            .ok()
            .filter(|&frame_type| frame_type < ACELP_LTP_MODE[1][1].len())
            .ok_or(CodecError::Malformed("RF frame type out of range"))?;

        // LSF indices
        push_next_indice(st, st.rf_indx_lsf[offset][0] as u16, 8);
        push_next_indice(st, st.rf_indx_lsf[offset][1] as u16, 8);

        // ES pred
        push_next_indice(st, st.rf_indx_es_pred[offset] as u16, 3);

        let ltp_mode = ACELP_LTP_MODE[1][1][frame_type] as usize;
        let ltf_mode = ACELP_LTF_MODE[1][1][frame_type];
        let gains_mode = ACELP_GAINS_MODE[1][1][frame_type] as usize;

        // Subframe parameters
        for sfr in 0..usize::try_from(nb_subfr).unwrap_or(0).min(5) {
            // Pitch lag (5, or 8 bits)
            let n = ACELP_LTP_BITS_SFR[ltp_mode][sfr];
            if n != 0 {
                push_next_indice(st, st.rf_indx_pitch[offset][sfr] as u16, n);
            }

            // Adaptive codebook filtering (1 bit)
            if sub(ltf_mode, 2) == 0 {
                push_next_indice(st, st.rf_indx_ltf_mode[offset][sfr] as u16, 1);
            }

            // Innovative codebook
            if sub(rf_frame_type, RF_NOPRED) == 0
                || (sub(rf_frame_type, RF_GENPRED) == 0 && (sfr == 0 || sfr == 2))
            {
                push_next_indice(st, st.rf_indx_fcb[offset][sfr] as u16, 7);
            }

            // Gains (5b, 6b or 7b / subfr)
            if sfr == 0 || sfr == 2 {
                let n = ACELP_GAINS_BITS[gains_mode];
                push_next_indice(st, st.rf_indx_gain[offset][sfr] as u16, n);
            }
        }
        // tbe gainFr
        push_next_indice(st, st.rf_indx_tbe_gain_fr[offset] as u16, 2);
    }

    // IMPORTANT: the last three bits are always the rf_frame_type in the bitstream (for both ACELP
    // and TCX partial copy); the rf_frame_type indicates the length of the partial copy payload at
    // the decoder. The 2 bits before the rf_frame_type contain the fec_offset.
    if sub(fec_offset, 2) == 0 {
        push_next_indice(st, 0, 2);
    } else if sub(fec_offset, 3) == 0 || sub(fec_offset, 5) == 0 || sub(fec_offset, 7) == 0 {
        push_next_indice(st, ((fec_offset - 1) / 2) as u16, 2);
    }

    // write RF frame type last in the bitstream
    push_next_indice(st, rf_frame_type as u16, 3);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::com::bitstream::reset_indices_enc;

    #[test]
    fn the_frame_type_closes_the_partial_copy_in_three_bits() {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        assert!(enc_prm_rf(&mut st, 0, 0).is_ok());
        assert_eq!((st.ind_list[0].value, st.ind_list[0].nb_bits), (0, 3));
        assert_eq!(st.nb_bits_tot, 3);
    }

    #[test]
    fn fec_offset_is_written_before_the_frame_type() {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        assert!(enc_prm_rf(&mut st, 0, 5).is_ok());
        // (5 - 1) / 2 in two bits, then the frame type
        assert_eq!((st.ind_list[0].value, st.ind_list[0].nb_bits), (2, 2));
        assert_eq!((st.ind_list[1].value, st.ind_list[1].nb_bits), (0, 3));
    }

    #[test]
    fn offsets_outside_the_rf_buffers_are_rejected() {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        assert!(enc_prm_rf(&mut st, 0, 9).is_err());
        assert!(enc_prm_rf(&mut st, 0, -1).is_err());
        assert!(enc_prm_rf(&mut st, 8, 0).is_err());
        assert_eq!(st.nb_bits_tot, 0);
    }
}
