//! TS 26.442 `lib_enc/swb_tbe_enc_fx.c`: the TBE parameters of the channel-aware and 9.6 kbit/s
//! frames written to the bitstream (`tbe_write_bitstream_fx`).
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::cnst::{
    ACELP_24K40, ACELP_32K, ACELP_9K60, BITS_TEC, BITS_TFA, FB, MIRROR_POINT_BITS, NB_SUBFR16K,
    NUM_BITS_LBR_WB_LSF, NUM_BITS_SHB_ENER_SF, NUM_BITS_SHB_FRAMEGAIN,
    NUM_BITS_SHB_FRAMEGAIN_LBR_WB, NUM_BITS_SHB_RES_GS, NUM_BITS_SHB_SUBGAINS, NUM_BITS_SHB_VF,
    NUM_LSF_GRID_BITS, NUM_Q_LSF, SWB, WB,
};
use crate::evs::com::bitstream::push_next_indice;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::LSF_Q_NUM_BITS;
use crate::itu::basic_ops::{l_sub, sub};

/// `tbe_write_bitstream_fx`: write the TBE indices kept in the state (the WB LSF and frame gain
/// at 9.6 kbit/s and in the RF frames, the SWB / FB LSFs, gains and the 24.4 / 32 kbit/s side
/// information, the TEC / TFA flags, and the FB slope) with `push_next_indice`.
pub fn tbe_write_bitstream(st: &mut EncoderState) {
    if (st.rf_mode != 0 || l_sub(st.total_brate, i32::from(ACELP_9K60)) == 0)
        && sub(st.bwidth, WB) == 0
    {
        // WB LSF
        push_next_indice(st, st.lsf_wb as u16, NUM_BITS_LBR_WB_LSF);
        // WB frame gain
        push_next_indice(st, st.g_frame_wb as u16, NUM_BITS_SHB_FRAMEGAIN_LBR_WB);
    } else if l_sub(st.total_brate, i32::from(ACELP_9K60)) >= 0
        && l_sub(st.total_brate, i32::from(ACELP_32K)) <= 0
        && (sub(st.bwidth, SWB) == 0 || sub(st.bwidth, FB) == 0)
    {
        // LSF coefficients
        if sub(st.rf_mode, 1) == 0 || l_sub(st.total_brate, i32::from(ACELP_9K60)) == 0 {
            push_next_indice(st, st.lsf_idx[0] as u16, 8);
        } else {
            for i in 0..NUM_Q_LSF as usize {
                push_next_indice(st, st.lsf_idx[i] as u16, LSF_Q_NUM_BITS[i]);
            }
            // LSF mirror points
            push_next_indice(st, st.m_idx as u16, MIRROR_POINT_BITS);
            // LSF grid points
            push_next_indice(st, st.grid_idx as u16, NUM_LSF_GRID_BITS);
        }
        // gain shape
        push_next_indice(st, st.idx_sub_gains as u16, NUM_BITS_SHB_SUBGAINS);
        // frame gain
        push_next_indice(st, st.idx_frame_gain as u16, NUM_BITS_SHB_FRAMEGAIN);
        if l_sub(st.total_brate, i32::from(ACELP_24K40)) >= 0 {
            // sub-frame energy
            push_next_indice(st, st.idx_shb_fr_gain as u16, NUM_BITS_SHB_ENER_SF);
            // gain shapes of the residual
            for i in 0..NB_SUBFR16K as usize {
                push_next_indice(st, st.idx_res_gs[i] as u16, NUM_BITS_SHB_RES_GS);
            }
            // voicing factor
            push_next_indice(st, st.idx_mix_fac as u16, NUM_BITS_SHB_VF);
        }
        if sub(st.tec_tfa, 1) == 0 {
            push_next_indice(st, st.tec_flag as u16, BITS_TEC);
            push_next_indice(st, st.tfa_flag as u16, BITS_TFA);
        }
    }
    if sub(st.bwidth, FB) == 0 {
        push_next_indice(st, st.idx_gain as u16, 4);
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

    fn bits_written(st: &EncoderState) -> i16 {
        st.nb_bits_tot
    }

    #[test]
    fn the_wb_frame_writes_the_lsf_index_and_the_frame_gain() {
        let mut st = fresh();
        st.total_brate = 9600;
        st.bwidth = WB;
        st.lsf_wb = 2;
        st.g_frame_wb = 9;
        tbe_write_bitstream(&mut st);
        assert_eq!(bits_written(&st), 2 + 4);
    }

    #[test]
    fn the_swb_24k4_frame_writes_the_full_side_information_and_the_tec_flags() {
        let mut st = fresh();
        st.total_brate = 24400;
        st.bwidth = SWB;
        st.tec_tfa = 1;
        tbe_write_bitstream(&mut st);
        let lsf: i16 = LSF_Q_NUM_BITS.iter().sum::<i16>();
        // five LSF indices, mirror point, grid, gain shape, frame gain, energy, five residual gain
        // shapes, voicing factor, TEC and TFA flags
        assert_eq!(
            bits_written(&st),
            lsf + 2 + 2 + 5 + 5 + 6 + 5 * 3 + 3 + 1 + 1
        );
    }

    #[test]
    fn the_9k6_swb_frame_writes_one_8_bit_lsf_vector_and_the_fb_frame_its_slope() {
        let mut st = fresh();
        st.total_brate = 9600;
        st.bwidth = SWB;
        tbe_write_bitstream(&mut st);
        assert_eq!(bits_written(&st), 8 + 5 + 5);
        let mut st = fresh();
        st.total_brate = 13200;
        st.bwidth = FB;
        tbe_write_bitstream(&mut st);
        assert_eq!(
            bits_written(&st),
            LSF_Q_NUM_BITS.iter().sum::<i16>() + 2 + 2 + 5 + 5 + 4
        );
    }
}
