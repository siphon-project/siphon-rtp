//! TS 26.442 `lib_enc/swb_tbe_enc_fx.c`: the SHB LSF quantiser (`Quant_BWE_LSF_fx` with
//! `Quant_lower_LSF_fx`, `Quant_mirror_point_fx`, `Find_LSF_grid_fx`) and the gain frame smoothing
//! and attenuation control (`gainFrSmooth_En_fx`).
//!
//! `Overflow` and `Carry`: nothing in these functions reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::cnst::{ACELP_24K40, FB_TBE};
use crate::evs::cnst::{
    IND_SHB_GRID, IND_SHB_LSF, IND_SHB_MIRROR, LPC_SHB_ORDER, L_FRAME16K, L_SHB_LAHEAD, MAX_LSF_FX,
    MAX_LSF_FX_2, MIRROR_POINT_BITS, MIRROR_POINT_Q_CB_SIZE, MODE2, NUM_LSF_GRIDS,
    NUM_LSF_GRID_BITS, NUM_MAP_LSF, NUM_Q_LSF, SWB_TBE,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::tools::{fir, set16, squant};
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    GRID_SMOOTHING_FX, LSF_GRID_FX, LSF_Q_CB_FX, LSF_Q_CB_SIZE_FX, LSF_Q_NUM_BITS,
    MIRROR_POINT_Q_CB_FX,
};
use crate::itu::basic_ops::{
    add, div_s, l_mac, l_mult, l_shl, l_sub, mult_r, norm_s, round_word, shl, sub,
};
use crate::itu::stl2009::{l_mac0, mac_r};

/// `Quant_lower_LSF_fx`: quantise the lower `NUM_Q_LSF` LSFs of `lsf` (Q15) differentially to
/// `lsf_q`, the indices in `lsf_idx`.
pub fn quant_lower_lsf(lsf: &[i16], lsf_q: &mut [i16], lsf_idx: &mut [i16]) {
    let mut quantised: i16 = 0;
    lsf_idx[0] = squant(lsf[0], &mut quantised, LSF_Q_CB_FX[0], LSF_Q_CB_SIZE_FX[0]);
    lsf_q[0] = quantised;
    for i in 1..NUM_Q_LSF as usize {
        lsf_idx[i] = squant(
            sub(lsf[i], lsf_q[i - 1]),
            &mut quantised,
            LSF_Q_CB_FX[i],
            LSF_Q_CB_SIZE_FX[i],
        );
        lsf_q[i] = add(lsf_q[i - 1], quantised);
    }
}

/// `Quant_mirror_point_fx`: quantise the mirror point of the upper LSFs; `m` receives it (Q15),
/// the return value is its index.
pub fn quant_mirror_point(lsf: &[i16], lsf_q: &[i16], m: &mut i16) -> i16 {
    let m_diff = mult_r(
        sub(lsf[NUM_Q_LSF as usize], lsf_q[NUM_Q_LSF as usize - 1]),
        16384,
    );
    let m_idx = squant(m_diff, m, &MIRROR_POINT_Q_CB_FX, MIRROR_POINT_Q_CB_SIZE);
    *m = add(lsf_q[NUM_Q_LSF as usize - 1], *m);
    m_idx
}

/// `Find_LSF_grid_fx`: choose the grid that, mirrored about `m` and smoothed, is nearest to the
/// upper LSFs of `lsf`; the smoothed upper LSFs go to `lsf_q[NUM_Q_LSF..]`. Returns the grid index.
pub fn find_lsf_grid(lsf: &[i16], lsf_q: &mut [i16], m: i16) -> i16 {
    let map = NUM_MAP_LSF as usize;
    let lower = NUM_Q_LSF as usize;
    let mut lsf_map = [0i16; NUM_MAP_LSF as usize];
    let mut grid = [[0i16; NUM_MAP_LSF as usize]; NUM_LSF_GRIDS as usize];
    let mut lsf_t = [0i16; NUM_MAP_LSF as usize];
    let mut lsf_smooth = [0i16; NUM_MAP_LSF as usize];
    let mut i_best: i16 = 0;

    let mut tmp = shl(m, 1);
    for j in 0..map {
        lsf_map[j] = sub(tmp, lsf_q[map - 1 - j]);
    }
    if sub(m, MAX_LSF_FX_2) > 0 {
        let offset = lsf_map[0];
        let exp = norm_s(m);
        tmp = div_s(shl(1, sub(14, exp)), m);
        let l_tmp = l_mult(sub(MAX_LSF_FX, m), tmp);
        let scale = round_word(l_shl(l_tmp, exp + 1));
        for value in &mut lsf_map {
            tmp = mult_r(sub(*value, offset), scale);
            *value = add(tmp, offset);
        }
    }

    let last_q_lsf = lsf_q[lower - 1];
    let scale = sub(MAX_LSF_FX, last_q_lsf);
    for i in 0..NUM_LSF_GRIDS as usize {
        for j in 0..map {
            grid[i][j] = add(mult_r(LSF_GRID_FX[i][j], scale), last_q_lsf);
        }
    }

    let mut d_best = i32::MAX;
    for i in 0..NUM_LSF_GRIDS as usize {
        let mut d: i32 = 0;
        for j in 0..map {
            // lsf_t[j] = (1 - grid_smoothing[j]) * lsf_map[j] + grid_smoothing[j] * grid[i][j]
            tmp = sub(32767, GRID_SMOOTHING_FX[j]);
            tmp = mult_r(tmp, lsf_map[j]);
            let tmp1 = mult_r(GRID_SMOOTHING_FX[j], grid[i][j]);
            lsf_t[j] = add(tmp, tmp1);
            tmp = sub(lsf_t[j], lsf[lower + j]);
            d = l_mac0(d, tmp, tmp);
        }
        if l_sub(d, d_best) < 0 {
            lsf_smooth = lsf_t;
            d_best = d;
            i_best = i as i16;
        }
    }
    lsf_q[lower..lower + map].copy_from_slice(&lsf_smooth);
    i_best
}

/// `Quant_BWE_LSF_fx`: quantise the SHB LSFs `lsf_shb` (21 bits: five differential, a mirror point
/// and a grid) into `q_lsfs`, pushing the indices (not in MODE2) and keeping them in the state.
pub fn quant_bwe_lsf(st: &mut EncoderState, lsf_shb: &[i16], q_lsfs: &mut [i16]) {
    let order = LPC_SHB_ORDER as usize;
    let mut lsf = [0i16; LPC_SHB_ORDER as usize];
    let mut lsf_q = [0i16; LPC_SHB_ORDER as usize];
    let mut lsf_idx = [0i16; NUM_Q_LSF as usize];
    let mut m: i16 = 0;

    for i in 0..order {
        lsf[i] = sub(16384, lsf_shb[order - 1 - i]);
    }
    quant_lower_lsf(&lsf, &mut lsf_q, &mut lsf_idx);
    for i in 0..NUM_Q_LSF as usize {
        st.lsf_idx[i] = lsf_idx[i];
        if sub(st.codec_mode, MODE2) != 0 {
            push_indice(st, IND_SHB_LSF, lsf_idx[i] as u16, LSF_Q_NUM_BITS[i]);
        }
    }
    let m_idx = quant_mirror_point(&lsf, &lsf_q, &mut m);
    st.m_idx = m_idx;
    if sub(st.codec_mode, MODE2) != 0 {
        push_indice(st, IND_SHB_MIRROR, m_idx as u16, MIRROR_POINT_BITS);
    }
    let grid_idx = find_lsf_grid(&lsf, &mut lsf_q, m);
    st.grid_idx = grid_idx;
    if sub(st.codec_mode, MODE2) != 0 {
        push_indice(st, IND_SHB_GRID, grid_idx as u16, NUM_LSF_GRID_BITS);
    }
    for i in 0..order {
        q_lsfs[i] = sub(16384, lsf_q[order - 1 - i]);
    }
}

/// `gainFrSmooth_En_fx`: tonal-signal handling of the SHB target `shb_frame[shb_frame_at..]`
/// (`L_FRAME16k + L_SHB_LAHEAD` samples, filtered in place by the LPC when the LSP spacing is
/// small) and the frame gain smoothing / attenuation decisions: `ma_lsp_shb_spacing` is the
/// moving-average LSP spacing, `fr_gain_attenuate` / `fr_gain_smooth_en` the flags.
pub fn gain_fr_smooth_en(
    st: &mut EncoderState,
    shb_frame: &mut [i16],
    shb_frame_at: usize,
    lpc_shb: &[i16],
    lsp_shb: &[i16],
    ma_lsp_shb_spacing: &mut i16,
    fr_gain_attenuate: &mut i16,
    fr_gain_smooth_en: &mut i16,
) {
    const FRAME: usize = (L_FRAME16K + L_SHB_LAHEAD) as usize;
    let mut temp_shb_frame = [0i16; FRAME];

    *fr_gain_attenuate = 0;
    *fr_gain_smooth_en = 0;
    *ma_lsp_shb_spacing = 16384;
    let mut lsp_spacing = lsp_shb[0];

    // the mean square error in LSPs from the current frame to the past frames
    let mut temp_q15_1 = sub(lsp_shb[0], st.lsp_shb_slow_interpl[0]);
    let mut temp_q15_2 = sub(lsp_shb[0], st.lsp_shb_fast_interpl[0]);
    let mut lsp_slow_evol_rate = l_mult(temp_q15_1, temp_q15_1);
    let mut lsp_fast_evol_rate = l_mult(temp_q15_2, temp_q15_2);

    // update the slow and fast LSP interpolation for the next frame
    let mut temp_q31 = l_mult(st.lsp_shb_slow_interpl[0], 22937);
    st.lsp_shb_slow_interpl[0] = mac_r(temp_q31, lsp_shb[0], 9830);
    temp_q31 = l_mult(st.lsp_shb_fast_interpl[0], 9830);
    st.lsp_shb_fast_interpl[0] = mac_r(temp_q31, lsp_shb[0], 22937);

    for i in 1..LPC_SHB_ORDER as usize {
        temp_q15_1 = sub(lsp_shb[i], lsp_shb[i - 1]);
        lsp_spacing = lsp_spacing.min(temp_q15_1);

        temp_q15_1 = sub(lsp_shb[i], st.lsp_shb_slow_interpl[i]);
        temp_q15_2 = sub(lsp_shb[i], st.lsp_shb_fast_interpl[i]);
        lsp_slow_evol_rate = l_mac(lsp_slow_evol_rate, temp_q15_1, temp_q15_1);
        lsp_fast_evol_rate = l_mac(lsp_fast_evol_rate, temp_q15_2, temp_q15_2);

        temp_q31 = l_mult(st.lsp_shb_slow_interpl[i], 22937);
        st.lsp_shb_slow_interpl[i] = mac_r(temp_q31, lsp_shb[i], 9830);
        temp_q31 = l_mult(st.lsp_shb_fast_interpl[i], 9830);
        st.lsp_shb_fast_interpl[i] = mac_r(temp_q31, lsp_shb[i], 22937);
    }

    if sub(st.last_extl, SWB_TBE) != 0
        && sub(st.last_extl, FB_TBE) != 0
        && sub(lsp_spacing, 262) < 0
    {
        st.lsp_shb_spacing = [lsp_spacing; 3];
        st.prev_fr_gain_atten = 1;
        set16(&mut st.shb_inv_filt_mem, 0, LPC_SHB_ORDER);
    }

    // the moving average LSP spacing
    temp_q31 = l_mult(st.lsp_shb_spacing[0], 3277); // 0.1
    temp_q31 = l_mac(temp_q31, st.lsp_shb_spacing[1], 6553); // 0.2
    temp_q31 = l_mac(temp_q31, st.lsp_shb_spacing[2], 9830); // 0.3
    *ma_lsp_shb_spacing = mac_r(temp_q31, lsp_spacing, 13107); // 0.4
    st.lsp_shb_spacing[0] = st.lsp_shb_spacing[1];
    st.lsp_shb_spacing[1] = st.lsp_shb_spacing[2];
    st.lsp_shb_spacing[2] = lsp_spacing;

    if (sub(lsp_spacing, 262) < 0
        && (sub(*ma_lsp_shb_spacing, 164) < 0 || sub(st.prev_fr_gain_atten, 1) == 0))
        || sub(lsp_spacing, 105) <= 0
    {
        *fr_gain_attenuate = 1;
        if l_sub(st.total_brate, i32::from(ACELP_24K40)) != 0 {
            temp_shb_frame.copy_from_slice(&shb_frame[shb_frame_at..shb_frame_at + FRAME]);
            fir(
                &temp_shb_frame,
                lpc_shb,
                &mut shb_frame[shb_frame_at..],
                &mut st.shb_inv_filt_mem,
                FRAME as i16,
                LPC_SHB_ORDER,
                1,
                3,
            );
        } else {
            set16(&mut st.shb_inv_filt_mem, 0, LPC_SHB_ORDER);
        }
        if l_sub(lsp_slow_evol_rate, 2147484) < 0 && l_sub(lsp_fast_evol_rate, 2147484) < 0 {
            // 0.001 in Q31
            *fr_gain_smooth_en = 1;
        }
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

    #[test]
    fn quantising_lsfs_records_five_lower_indices_a_mirror_point_and_a_grid() {
        let mut st = fresh();
        st.codec_mode = 1;
        let lsf: Vec<i16> = (1..=10).map(|i| (i * 1400) as i16).collect();
        let mut quantised = [0i16; 10];
        quant_bwe_lsf(&mut st, &lsf, &mut quantised);
        assert!(quantised.iter().all(|&lsf| lsf > 0 && lsf < 16384));
        assert_eq!(st.ind_list[IND_SHB_LSF as usize].nb_bits, 4);
        assert_eq!(st.ind_list[IND_SHB_MIRROR as usize].nb_bits, 2);
        assert_eq!(st.ind_list[IND_SHB_GRID as usize].nb_bits, 2);
        assert!(st.grid_idx >= 0 && st.grid_idx < 4);
    }

    #[test]
    fn mode2_keeps_the_indices_out_of_the_list() {
        let mut st = fresh();
        st.codec_mode = 2;
        let lsf: Vec<i16> = (1..=10).map(|i| (i * 1400) as i16).collect();
        let mut quantised = [0i16; 10];
        quant_bwe_lsf(&mut st, &lsf, &mut quantised);
        assert_eq!(st.ind_list[IND_SHB_LSF as usize].nb_bits, -1);
        assert!(st.lsf_idx[0] >= 0);
    }

    #[test]
    fn well_spaced_lsps_leave_the_target_and_the_flags_alone() {
        let mut st = fresh();
        st.last_extl = SWB_TBE;
        let lsp: Vec<i16> = (1..=10).map(|i| (i * 1400) as i16).collect();
        let lpc = [4096i16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut frame = vec![5i16; 400];
        let (mut spacing, mut attenuate, mut smooth) = (0, 9, 9);
        gain_fr_smooth_en(
            &mut st,
            &mut frame,
            10,
            &lpc,
            &lsp,
            &mut spacing,
            &mut attenuate,
            &mut smooth,
        );
        assert_eq!((attenuate, smooth), (0, 0));
        assert!(frame.iter().all(|&sample| sample == 5));
        assert_eq!(st.lsp_shb_spacing[2], 1400);
    }

    #[test]
    fn a_tight_lsp_pair_attenuates_and_filters_the_target() {
        let mut st = fresh();
        st.last_extl = SWB_TBE;
        st.total_brate = 13200;
        let mut lsp: Vec<i16> = (1..=10).map(|i| (i * 1400) as i16).collect();
        lsp[4] = lsp[3] + 50;
        let lpc = [4096i16, 1000, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut frame = vec![1000i16; 400];
        let (mut spacing, mut attenuate, mut smooth) = (0, 0, 0);
        gain_fr_smooth_en(
            &mut st,
            &mut frame,
            10,
            &lpc,
            &lsp,
            &mut spacing,
            &mut attenuate,
            &mut smooth,
        );
        assert_eq!(attenuate, 1);
        assert_ne!(frame[11], 1000);
        assert_eq!(frame[0], 1000);
    }
}
