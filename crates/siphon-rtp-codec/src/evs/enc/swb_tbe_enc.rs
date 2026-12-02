//! TS 26.442 `lib_enc/swb_tbe_enc_fx.c`: the WB and SWB / FB TBE encoders (`wb_tbe_enc_fx`,
//! `swb_tbe_enc_fx` with the gain and LSF quantisers, the memory rescaling and
//! `tbe_write_bitstream_fx`) and the buffer initialisation and reset. `fb_tbe_enc_fx` (the FB
//! layer's own parameters, not reached by the 13.2 kbit/s encoder vectors) is not ported yet.

use crate::evs::cnst::{
    ACELP_CORE, ALLPASSSECTIONS_STEEP, FB, FB_TBE, LPC_SHB_ORDER, LPC_SHB_ORDER_WB, L_LOOK_16K,
    L_SHB_LAHEAD, L_SUBFR16K, NL_BUFF_OFFSET, PIT16K_MAX, SWB, WB,
};
use crate::evs::com::swb_tbe_com::{swb_tbe_reset, wb_tbe_extras_reset};
use crate::evs::com::tools::{set16, set32};
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::sub;

pub mod gain;
pub mod memory;
pub mod quant_gain;
pub mod quant_lsf;
pub mod swb;
pub mod wb;
pub mod write;

pub use gain::{estimate_shb_frame_gain, estimate_shb_gain_shape, pow_off_pk};
pub use memory::{
    find_max_mem_enc, find_max_mem_wb_enc, rescale_gen_shb_mem_enc, rescale_gen_wb_mem_enc,
};
pub use swb::swb_tbe_enc;
pub use wb::wb_tbe_enc;
pub use write::tbe_write_bitstream;

/// `InitSWBencBuffer_fx`: reset the SHB encoder's buffers.
pub fn init_swb_enc_buffer(st: &mut EncoderState) {
    set16(&mut st.old_speech_shb, 0, L_LOOK_16K + L_SUBFR16K);
    set16(&mut st.old_bwe_exc, 0, PIT16K_MAX * 2);
    st.bwe_seed[0] = 23;
    st.bwe_seed[1] = 59;
    set16(&mut st.old_bwe_exc_extended, 0, NL_BUFF_OFFSET);
    st.bwe_non_lin_prev_scale = 0;
    set16(&mut st.state_ana_filt_shb, 0, 2 * ALLPASSSECTIONS_STEEP + 1);
    for memory in &mut st.elliptic_bpf_2_48k_mem[..4] {
        set32(memory, 0, 4);
    }
    st.prev_fb_energy = 0;
    set16(&mut st.elliptic_bpf_2_48k_mem_fx_q, 0, 4);
    st.prev_fb_energy_fx_q = 0;
    set16(&mut st.prev_lsp_shb, 0, 10);
    st.prev_q_bwe_exc = 31;
    st.prev_q_bwe_syn = 31;
    set16(&mut st.prev_lsp_wb, 0, 6);
    set16(&mut st.prev_lsp_wb_temp, 0, 6);
    set16(&mut st.prev_lpc_wb, 0, LPC_SHB_ORDER_WB);
}

/// `fb_tbe_reset_enc_fx`: reset the FB TBE encoder's elliptic band-pass memories and energy.
pub fn fb_tbe_reset_enc(
    elliptic_bpf_2_48k_mem: &mut [[i32; 4]; 4],
    prev_fb_energy: &mut i32,
    elliptic_bpf_2_48k_mem_q: &mut [i16; 4],
    prev_fb_energy_q: &mut i16,
) {
    for row in elliptic_bpf_2_48k_mem.iter_mut() {
        set32(row, 0, 4);
    }
    *prev_fb_energy = 0;
    set16(elliptic_bpf_2_48k_mem_q, 0, 4);
    *prev_fb_energy_q = 0;
}

/// `ResetSHBbuffer_Enc_fx`: reset the SHB encoder's filter memories.
pub fn reset_shb_buffer_enc(st: &mut EncoderState) {
    // states for the filters used in generating SHB excitation from WB excitation
    set16(
        &mut st.mem_gen_sh_bexc_filt_down_shb,
        0,
        2 * ALLPASSSECTIONS_STEEP + 1,
    );
    set32(&mut st.mem_csfilt, 0, 2);
    // states for the filters used in generating SHB signal from SHB excitation
    set16(&mut st.state_syn_shbexc, 0, L_SHB_LAHEAD);
    set16(&mut st.state_lpc_syn, 0, LPC_SHB_ORDER);
    if st.extl == FB_TBE {
        set16(&mut st.fb_state_lpc_syn, 0, LPC_SHB_ORDER);
        st.fb_tbe_demph = 0;
    }
    // states for the filters used in generating WB signal from WB excitation
    set16(&mut st.decim_state1, 0, 2 * ALLPASSSECTIONS_STEEP + 1);
    set16(&mut st.decim_state2, 0, 2 * ALLPASSSECTIONS_STEEP + 1);
    set16(
        &mut st.mem_gen_sh_bexc_filt_down_wb2,
        0,
        2 * ALLPASSSECTIONS_STEEP + 1,
    );
    set16(
        &mut st.mem_gen_sh_bexc_filt_down_wb3,
        0,
        2 * ALLPASSSECTIONS_STEEP + 1,
    );
    // overlap buffer used to Adjust SHB Frame Gain
    set16(&mut st.mem_stp_swb, 0, LPC_SHB_ORDER);
    st.gain_prec_swb = 16384; // Q14 = 1
    set16(&mut st.syn_overlap, 0, L_SHB_LAHEAD);
    st.tbe_demph = 0;
    st.tbe_premph = 0;
}

/// `TBEreset_enc_fx`: reset the TBE encoder buffers of `bandwidth` (WB, SWB or FB) after a switch
/// from a frame that did not use TBE; outside an ACELP past frame the bandwidth extension
/// excitation memory is cleared too.
pub fn tbe_reset_enc(st: &mut EncoderState, bandwidth: i16) {
    if sub(st.last_core, ACELP_CORE) != 0 {
        set16(&mut st.old_bwe_exc, 0, PIT16K_MAX * 2);
        st.bwe_non_lin_prev_scale = 0;
        st.prev_q_bwe_exc = 31;
    }

    if sub(bandwidth, WB) == 0 {
        wb_tbe_extras_reset(
            &mut st.mem_gen_sh_bexc_filt_down_wb2,
            &mut st.mem_gen_sh_bexc_filt_down_wb3,
        );
        set16(&mut st.mem_gen_sh_bexc_filt_down_shb, 0, 7);
        set16(&mut st.state_lpc_syn, 0, 10);
        set16(&mut st.state_syn_shbexc, 0, L_SHB_LAHEAD / 4);
        set16(&mut st.syn_overlap, 0, L_SHB_LAHEAD);
        set32(&mut st.mem_csfilt, 0, 2);
    } else if sub(bandwidth, SWB) == 0 || sub(bandwidth, FB) == 0 {
        set16(&mut st.state_ana_filt_shb, 0, 2 * ALLPASSSECTIONS_STEEP + 1);
        swb_tbe_reset(
            &mut st.mem_csfilt,
            &mut st.mem_gen_sh_bexc_filt_down_shb,
            &mut st.state_lpc_syn,
            &mut st.syn_overlap,
            &mut st.state_syn_shbexc,
            &mut st.tbe_demph,
            &mut st.tbe_premph,
            &mut st.mem_stp_swb,
            &mut st.gain_prec_swb,
        );
        if sub(bandwidth, FB) == 0 {
            set16(&mut st.fb_state_lpc_syn, 0, LPC_SHB_ORDER);
            st.fb_tbe_demph = 0;
            fb_tbe_reset_enc(
                &mut st.elliptic_bpf_2_48k_mem,
                &mut st.prev_fb_energy,
                &mut st.elliptic_bpf_2_48k_mem_fx_q,
                &mut st.prev_fb_energy_fx_q,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fb_tbe_reset_clears_the_band_pass_memories_and_the_energy() {
        let mut memory = [[7i32; 4]; 4];
        let mut energy = 5;
        let mut memory_q = [3i16; 4];
        let mut energy_q = 9;
        fb_tbe_reset_enc(&mut memory, &mut energy, &mut memory_q, &mut energy_q);
        assert_eq!(memory, [[0; 4]; 4]);
        assert_eq!((energy, memory_q, energy_q), (0, [0; 4], 0));
    }

    #[test]
    fn init_clears_the_buffers_and_sets_the_seeds() {
        let mut st = Box::new(EncoderState::zeroed());
        st.old_bwe_exc.fill(5);
        st.prev_q_bwe_exc = 0;
        init_swb_enc_buffer(&mut st);
        assert!(st.old_bwe_exc.iter().all(|&v| v == 0));
        assert_eq!(st.bwe_seed[..2], [23, 59]);
        assert_eq!((st.prev_q_bwe_exc, st.prev_q_bwe_syn), (31, 31));
    }

    #[test]
    fn reset_clears_the_fb_memories_only_for_fb_tbe() {
        let mut st = Box::new(EncoderState::zeroed());
        st.fb_state_lpc_syn.fill(5);
        st.fb_tbe_demph = 5;
        st.extl = FB_TBE - 1;
        reset_shb_buffer_enc(&mut st);
        assert_eq!(st.fb_tbe_demph, 5);
        st.extl = FB_TBE;
        reset_shb_buffer_enc(&mut st);
        assert_eq!(st.fb_tbe_demph, 0);
        assert!(st.fb_state_lpc_syn.iter().all(|&v| v == 0));
        assert_eq!(st.gain_prec_swb, 16384);
    }

    #[test]
    fn a_wb_reset_clears_the_wb_memories_and_keeps_the_swb_ones() {
        let mut st = Box::new(EncoderState::zeroed());
        st.last_core = ACELP_CORE;
        st.mem_gen_sh_bexc_filt_down_wb2 = [3; 7];
        st.mem_gen_sh_bexc_filt_down_shb = [3; 7];
        st.state_lpc_syn = [3; 10];
        st.syn_overlap = [3; 20];
        st.mem_csfilt = [3; 2];
        st.mem_stp_swb = [3; 10];
        st.old_bwe_exc = [3; 578];
        tbe_reset_enc(&mut st, WB);
        assert_eq!(st.mem_gen_sh_bexc_filt_down_wb2, [0; 7]);
        assert_eq!(st.mem_gen_sh_bexc_filt_down_shb, [0; 7]);
        assert_eq!(
            (st.state_lpc_syn, st.syn_overlap, st.mem_csfilt),
            ([0; 10], [0; 20], [0; 2])
        );
        assert_eq!(st.mem_stp_swb, [3; 10]);
        // the excitation memory is only cleared after a core other than ACELP
        assert_eq!(st.old_bwe_exc, [3; 578]);
        st.last_core = 1;
        tbe_reset_enc(&mut st, WB);
        assert_eq!((st.old_bwe_exc, st.prev_q_bwe_exc), ([0; 578], 31));
    }
}
