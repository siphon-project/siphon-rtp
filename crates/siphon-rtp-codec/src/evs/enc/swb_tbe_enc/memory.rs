//! TS 26.442 `lib_enc/swb_tbe_enc_fx.c`: the headroom search over the TBE encoder's memories and
//! their rescaling (`find_max_mem_enc`, `rescale_genSHB_mem_enc`, `find_max_mem_wb_enc`,
//! `rescale_genWB_mem_enc`).
//!
//! `Overflow` and `Carry`: nothing in these functions reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::cnst::FB_TBE;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{abs_s, l_abs, l_shl, l_sub, norm_l, norm_s, shl, sub};
use crate::itu::stl2009::shl_r;

/// `find_max_mem_enc`: the headroom `n_mem` (of the extended-excitation, filter and emphasis
/// memories, bounded by the 32-bit comb filter memory) and `n_mem2` (of the synthesis filter
/// memories) of the SWB TBE encoder.
pub fn find_max_mem_enc(st: &EncoderState, n_mem: &mut i16, n_mem2: &mut i16) {
    let mut max: i16 = 0;
    let mut max2: i16 = 0;

    for i in 0..12 {
        max = max.max(abs_s(st.old_bwe_exc_extended[i]));
    }
    for i in 0..(2 * 3 + 1) {
        max = max.max(abs_s(st.mem_gen_sh_bexc_filt_down_shb[i]));
    }
    for i in 0..10 {
        max2 = max2.max(abs_s(st.state_lpc_syn[i]));
    }
    for i in 0..20 {
        max2 = max2.max(abs_s(st.state_syn_shbexc[i]));
    }
    for i in 0..10 {
        max2 = max2.max(abs_s(st.mem_stp_swb[i]));
    }
    *n_mem2 = norm_s(max2);
    if max2 == 0 {
        *n_mem2 = 15;
    }
    if l_sub(st.total_brate, 24400) < 0 {
        max = max.max(max2);
    }
    max = max.max(abs_s(st.tbe_demph));
    max = max.max(abs_s(st.tbe_premph));
    if sub(st.extl, FB_TBE) == 0 {
        for i in 0..10 {
            max = max.max(abs_s(st.fb_state_lpc_syn[i]));
        }
        max = max.max(abs_s(st.fb_tbe_demph));
    }
    *n_mem = norm_s(max);
    if max == 0 {
        *n_mem = 15;
    }
    let lmax = l_abs(st.mem_csfilt[0]);
    let mut n_mem_32 = norm_l(lmax);
    if lmax == 0 {
        n_mem_32 = 31;
    }
    let temp = sub((*n_mem).min(n_mem_32), 1);
    *n_mem = temp.max(0);
}

/// `rescale_genSHB_mem_enc`: shift the SWB TBE memories left by `sf` bits (right for a negative
/// `sf`) to follow a change of the excitation's Q.
pub fn rescale_gen_shb_mem_enc(st: &mut EncoderState, sf: i16) {
    for sample in &mut st.old_bwe_exc_extended[..12] {
        *sample = shl(*sample, sf);
    }
    for sample in &mut st.mem_gen_sh_bexc_filt_down_shb[..7] {
        *sample = shl(*sample, sf);
    }
    if l_sub(st.total_brate, 24400) < 0 {
        for sample in &mut st.state_lpc_syn[..10] {
            *sample = shl(*sample, sf);
        }
        for sample in &mut st.state_syn_shbexc[..20] {
            *sample = shl(*sample, sf);
        }
    }
    st.mem_csfilt[0] = l_shl(st.mem_csfilt[0], sf);
    st.tbe_demph = shl_r(st.tbe_demph, sf);
    st.tbe_premph = shl_r(st.tbe_premph, sf);
}

/// `find_max_mem_wb_enc`: the headroom `n_mem` of the WB TBE encoder's memories.
pub fn find_max_mem_wb_enc(st: &EncoderState, n_mem: &mut i16) {
    let mut max: i16 = 0;
    let mut lmax: i32 = 0;

    for i in 0..12 {
        max = max.max(abs_s(st.old_bwe_exc_extended[i]));
    }
    for i in 0..7 {
        max = max.max(abs_s(st.mem_gen_sh_bexc_filt_down_shb[i]));
    }
    for i in 0..7 {
        max = max.max(abs_s(st.mem_gen_sh_bexc_filt_down_wb2[i]));
    }
    for i in 0..7 {
        max = max.max(abs_s(st.mem_gen_sh_bexc_filt_down_wb3[i]));
    }
    for i in 0..10 {
        max = max.max(abs_s(st.state_lpc_syn[i]));
    }
    for i in 0..5 {
        max = max.max(abs_s(st.state_syn_shbexc[i]));
    }
    *n_mem = if max == 0 { 15 } else { norm_s(max) };
    for i in 0..2 {
        lmax = lmax.max(l_abs(st.mem_csfilt[i]));
    }
    let n_mem_32 = if lmax == 0 { 31 } else { norm_l(lmax) };
    *n_mem = sub((*n_mem).min(n_mem_32), 1);
    *n_mem = (*n_mem).max(0);
}

/// `rescale_genWB_mem_enc`: shift the WB TBE memories left by `sf` bits.
pub fn rescale_gen_wb_mem_enc(st: &mut EncoderState, sf: i16) {
    for sample in &mut st.old_bwe_exc_extended[..12] {
        *sample = shl(*sample, sf);
    }
    for sample in &mut st.state_lpc_syn[..10] {
        *sample = shl(*sample, sf);
    }
    for sample in &mut st.state_syn_shbexc[..5] {
        *sample = shl(*sample, sf);
    }
    for sample in &mut st.mem_gen_sh_bexc_filt_down_shb[..7] {
        *sample = shl(*sample, sf);
    }
    for sample in &mut st.mem_gen_sh_bexc_filt_down_wb2[..7] {
        *sample = shl(*sample, sf);
    }
    for sample in &mut st.mem_gen_sh_bexc_filt_down_wb3[..7] {
        *sample = shl(*sample, sf);
    }
    for memory in &mut st.mem_csfilt[..2] {
        *memory = l_shl(*memory, sf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Box<EncoderState> {
        Box::new(EncoderState::zeroed())
    }

    #[test]
    fn silent_memories_have_the_full_headroom_minus_one() {
        let st = fresh();
        let (mut n_mem, mut n_mem2) = (0, 0);
        find_max_mem_enc(&st, &mut n_mem, &mut n_mem2);
        assert_eq!((n_mem, n_mem2), (14, 15));
        find_max_mem_wb_enc(&st, &mut n_mem);
        assert_eq!(n_mem, 14);
    }

    #[test]
    fn a_large_synthesis_memory_limits_n_mem2_and_below_24k4_n_mem() {
        let mut st = fresh();
        st.total_brate = 13200;
        st.state_lpc_syn[3] = 8192;
        let (mut n_mem, mut n_mem2) = (0, 0);
        find_max_mem_enc(&st, &mut n_mem, &mut n_mem2);
        assert_eq!(n_mem2, 1);
        assert_eq!(n_mem, 0);
        st.total_brate = 24400;
        find_max_mem_enc(&st, &mut n_mem, &mut n_mem2);
        assert_eq!(n_mem, 14);
    }

    #[test]
    fn the_wide_comb_memory_bounds_the_wb_headroom() {
        let mut st = fresh();
        st.mem_csfilt[1] = 1 << 28;
        let mut n_mem = 0;
        find_max_mem_wb_enc(&st, &mut n_mem);
        assert_eq!(n_mem, 1);
    }

    #[test]
    fn rescaling_shifts_every_memory() {
        let mut st = fresh();
        st.total_brate = 13200;
        st.old_bwe_exc_extended[0] = 3;
        st.state_lpc_syn[9] = 5;
        st.mem_csfilt[0] = 7;
        st.tbe_demph = 6;
        rescale_gen_shb_mem_enc(&mut st, 2);
        assert_eq!(st.old_bwe_exc_extended[0], 12);
        assert_eq!(st.state_lpc_syn[9], 20);
        assert_eq!(st.mem_csfilt[0], 28);
        assert_eq!(st.tbe_demph, 24);
        st.mem_csfilt[1] = 1;
        st.state_syn_shbexc[4] = 2;
        rescale_gen_wb_mem_enc(&mut st, 1);
        assert_eq!((st.mem_csfilt[1], st.state_syn_shbexc[4]), (2, 4));
    }
}
