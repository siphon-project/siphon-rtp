//! TS 26.442 `lib_enc/cng_enc_fx.c`: the LP-based comfort-noise encoder `CNG_enc_fx` (SID and
//! no-data frames of the ACELP core and of AMR-WB IO; TS 26.445 §5.6) and the SHB part of the
//! file (`swb_CNG_enc_fx`, `shb_DTX_fx`, `shb_CNG_encod_fx`).
//!
//! `CNG_enc_fx` is one 1100-line function in the reference. It is split here at its own seams, in
//! its own order, with the locals that live across seams in `CngFrame`.
//!
//! `CNG_enc_fx` also calls the LSF quantisers: `isf_enc_amr_wb_fx` in AMR-WB IO mode, `lsf_enc_fx`
//! in the primary modes.

use crate::evs::basop::{l_extract_lc, mpy_32_16_1, mult_32_16};
use crate::evs::cnst::{
    ACELP_13K20, ACELP_16K40, ACELP_7K20, ACELP_8K00, ACELP_9K60, ACELP_LOOK_12K8, CNG_ISF_FACT_FX,
    DTX_HIST_SIZE, FRAME_NO_DATA, HO_HIST_SIZE, HQ_CORE, INACTIVE, IND_ACELP_16KHZ, IND_CNG_ENV1,
    IND_CNG_HO, IND_DITHERING, IND_ENERGY, IND_SHB_CNG_GAIN, IND_SID_BW, IND_SID_TYPE, IND_UNUSED,
    INT_FS_16K, INT_FS_FX, LG10, LOG2_L_FFT, LP_CNG, L_FFT, L_FRAME, L_FRAME16K, L_SUBFR, M,
    MIN_ACT_CNG_UPD, NB, NUM_ENV_CNG, SID_1K75, SID_2K40, SWB, WB,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::fft_rel_sas::fft_rel;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::lsf_tools::{e_lpc_f_isp_a_conversion, e_lpc_f_lsp_a_conversion, lsp2lsf};
use crate::evs::com::lsp_conv_poly::lsp_convert_poly;
use crate::evs::com::math_op::pow2;
use crate::evs::com::modif_fs::modify_fs_in_place;
use crate::evs::com::residu::residu3;
use crate::evs::com::tools::copy;
use crate::evs::enc::isf_enc_amr_wb::isf_enc_amr_wb;
use crate::evs::enc::lsf_enc::lsf_enc;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    CNG_DETAILS_CODEBOOK_FX, ENR_ATT_FX, HO_ATT_FX, W_DTX_HO_FX, W_HIST_FX, W_HIST_S_FX,
};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_shr,
    l_sub, mult, mult_r, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::{l_comp, mpy_32_16};
use crate::itu::stl2009::{l_mac0, l_mult0, mac_r};
use crate::CodecError;

/// Largest allowed increase of the energy index between SID frames.
const MAX_DELTA: i16 = 1;

/// The locals of `CNG_enc_fx` that more than one of its phases reads or writes.
struct CngFrame {
    /// Log2 of the speech energy (Q8).
    sp_enr: i16,
    /// `lp_sp_enr` before this frame's update.
    st_lp_sp_enr: i16,
    /// An energy step forced by a jump in the speech level.
    force_cn_step: i16,
    /// The two outlier entries of the LSP history, kept for the envelope averaging.
    max_idx1: [i16; 2],
    /// Number of hangover frames averaged (stored as `num_ho` in a SID frame).
    m: i16,
    /// Attenuation of the residual (Q8) for the envelope and energy.
    att: i16,
    /// Log2 of the residual energy (Q8).
    enr: i16,
    /// The residual's spectral envelope (Q6), later the quantiser's target.
    env: [i32; NUM_ENV_CNG as usize],
    /// Log2 of the quantised energy for the envelope target (Q6).
    enr1: i32,
}

/// An index of the reference's `Word16` counters and pointers into a state array.
fn at(index: i16) -> usize {
    usize::try_from(index).unwrap_or(0)
}

/// `CNG_enc_fx`: encode the comfort noise parameters of a SID (`SID_2k40`, `SID_1k75`) or no-data
/// frame: the residual energy index, the LSF vector and, in SID frames of the
/// primary modes, the spectral envelope index; track the hangover and history buffers used to
/// average the parameters.
///
/// `speech` holds the frame at `speech[speech_at..]` with at least `M` samples of history before
/// it (the residual filter reads them). `aq` receives `L_frame / 64` copies of the `A(z)`.
/// The reference's `exc_mem2` argument is always the state's own `exc_mem2`; `L_enr` (the residual
/// energy of the Levinson-Durbin recursion) is overwritten before it is read.
///
/// # Errors
/// None at present; the `Result` is kept for the callers' `?`.
pub fn cng_enc(
    st: &mut EncoderState,
    l_frame: i16,
    aq: &mut [i16],
    speech: &[i16],
    speech_at: usize,
    _l_enr: i32,
    lsp_new: &mut [i16],
    lsf_new: &mut [i16],
    allow_cn_step: &mut i16,
    burst_ho_cnt: i16,
    q_new: i16,
    q_env: &mut [i32],
    sid_bw: &mut i16,
) -> Result<(), CodecError> {
    let mut frame = CngFrame {
        sp_enr: 0,
        st_lp_sp_enr: st.lp_sp_enr,
        force_cn_step: 0,
        max_idx1: [0, 0],
        m: 0,
        att: 1,
        enr: 0,
        env: [0; NUM_ENV_CNG as usize],
        enr1: 0,
    };

    cng_enc_speech_energy(
        st,
        &mut frame,
        l_frame,
        speech,
        speech_at,
        q_new,
        burst_ho_cnt,
    );

    // update the pointer to circular buffer of old LSP vectors
    st.cng_hist_ptr = add(st.cng_hist_ptr, 1);
    if sub(st.cng_hist_ptr, DTX_HIST_SIZE) == 0 {
        st.cng_hist_ptr = 0;
    }

    // update the circular buffer of old LSP vectors with the new LSP vector
    let hist_at = at(st.cng_hist_ptr) * M as usize;
    st.cng_lsp_hist[hist_at..hist_at + M as usize].copy_from_slice(&lsp_new[..M as usize]);

    // Find CNG spectral envelope: find LSP median
    if (l_sub(st.core_brate, i32::from(SID_2K40)) == 0
        || l_sub(st.core_brate, i32::from(SID_1K75)) == 0)
        && sub(st.cng_cnt, sub(st.cng_hist_size, 1)) >= 0
    {
        cng_enc_lsp_median(st, &mut frame, lsp_new);
    }

    // Quantize CNG spectral envelope (only in SID frame): quantize the LSF vector
    *allow_cn_step = 0;
    if (st.cng_cnt == 0
        && sub(st.lp_sp_enr, 1536) > 0
        && sub(add(frame.st_lp_sp_enr, 1024), frame.sp_enr) < 0 // 4.0, Q8
        && st.first_cng != 0
        && st.old_enr_index >= 0
        && l_sub(st.last_core_brate, i32::from(SID_2K40)) > 0)
        || sub(frame.force_cn_step, 1) == 0
    {
        *allow_cn_step = 1;
    }
    if l_sub(st.core_brate, i32::from(SID_2K40)) == 0
        || l_sub(st.core_brate, i32::from(SID_1K75)) == 0
    {
        // LSF quantization
        if st.opt_amr_wb != 0 {
            // isf_enc_amr_wb_fx(st, lsf_new, lsp_new, NULL, NULL): with a null `Aq` and `stab_fac`
            // the quantiser only quantises the vector
            let mut unused_aq = [0i16; 4 * (M as usize + 1)];
            let mut unused_stab_fac = st.stab_fac;
            isf_enc_amr_wb(st, lsf_new, lsp_new, &mut unused_aq, &mut unused_stab_fac);
        } else {
            // lsf_enc_fx(st, L_frame, INACTIVE, lsf_new, lsp_new, 0, 0, 0, 100, Q_new): a SID
            // frame returns before the mid-frame LSPs and the interpolated A(z) are touched
            lsf_enc(
                st,
                l_frame,
                INACTIVE,
                lsf_new,
                lsp_new,
                &mut [],
                &mut [],
                100,
                q_new,
            );
        }
        // Reset CNG history if CNG frame length is changed
        if sub(st.bwidth, WB) == 0 && st.first_cng != 0 && sub(st.l_frame, st.last_cng_l_frame) != 0
        {
            st.ho_hist_size = 0;
        }
    } else {
        // Use old LSP vector
        copy(&st.lsp_old, lsp_new, M);
        copy(&st.lsf_old, lsf_new, M);
    }

    // Initialize the CNG spectral envelope in case of the very first CNG frame
    if st.first_cng == 0 {
        copy(&st.lsp_old, &mut st.lsp_cng, M);
    }

    // CNG spectral envelope update: find A(z) coefficients
    cng_enc_lsp_update(
        st,
        &mut frame,
        l_frame,
        lsp_new,
        allow_cn_step,
        burst_ho_cnt,
    );
    cng_enc_residual_analysis(st, &mut frame, l_frame, aq, speech, speech_at, q_new);

    // Quantize residual signal energy (only in SID frame)
    if l_sub(st.core_brate, i32::from(SID_2K40)) == 0
        || l_sub(st.core_brate, i32::from(SID_1K75)) == 0
    {
        cng_enc_quantise_energy(st, &mut frame, l_frame, lsp_new, *allow_cn_step, q_env);
    }

    // dithering bit for AMR-WB IO mode is always set to 0
    if l_sub(st.core_brate, i32::from(SID_1K75)) == 0 {
        push_indice(st, IND_DITHERING, 0, 1);
    }
    if l_sub(st.core_brate, i32::from(SID_2K40)) == 0 {
        if sub(st.l_frame, L_FRAME16K) == 0 {
            push_indice(st, IND_ACELP_16KHZ, 1, 1);
        } else {
            push_indice(st, IND_ACELP_16KHZ, 0, 1);
        }
    }

    if l_sub(st.core_brate, i32::from(SID_2K40)) == 0 {
        push_indice(st, IND_CNG_HO, st.burst_ho_cnt.min(7) as u16, 3);
        st.num_ho = frame.m;
        push_indice(st, IND_SID_TYPE, 0, 1);

        if l_sub(st.input_fs, 32000) < 0 {
            push_indice(st, IND_SID_BW, 0, 1);
            *sid_bw = 0;
        }
    }

    // Updates: update the SID frames counter
    if l_sub(st.core_brate, i32::from(SID_2K40)) == 0
        || l_sub(st.core_brate, i32::from(SID_1K75)) == 0
    {
        st.cng_cnt = 0;
        st.cng_hist_ptr = -1;
        // update frame length memory
        st.last_cng_l_frame = st.l_frame;
    } else {
        st.cng_cnt = add(st.cng_cnt, 1);
    }
    Ok(())
}

/// `CNG_enc_fx`, first phase: the log2 energy of the frame's speech (Q8) and its smoothed version
/// `lp_sp_enr`; a sudden jump in level after active speech forces an energy step.
fn cng_enc_speech_energy(
    st: &mut EncoderState,
    frame: &mut CngFrame,
    l_frame: i16,
    speech: &[i16],
    speech_at: usize,
    q_new: i16,
    burst_ho_cnt: i16,
) {
    let mut pt_sp = speech_at;
    let mut l_ener = l_deposit_l(1);
    if sub(l_frame, L_FRAME) == 0 {
        for _ in 0..128 {
            let mut l_tmp = l_mult0(speech[pt_sp], speech[pt_sp]);
            pt_sp += 1;
            l_tmp = l_mac0(l_tmp, speech[pt_sp], speech[pt_sp]);
            pt_sp += 1;
            l_ener = l_add(l_ener, l_shr(l_tmp, 7)); // 2*Q_new + 1, divide by L_frame done here
        }
    } else {
        // L_FRAME16k
        for _ in 0..2 {
            for _ in 0..80 {
                let mut l_tmp = l_mult0(speech[pt_sp], speech[pt_sp]);
                pt_sp += 1;
                l_tmp = l_mac0(l_tmp, speech[pt_sp], speech[pt_sp]);
                pt_sp += 1;
                // 256/320, Q15
                l_ener = l_add(l_ener, l_shr(mult_32_16(l_tmp, 26214), 7));
            }
        }
    }

    let mut hi = norm_l(l_ener);
    let lo = log2_norm_lc(l_shl(l_ener, hi));
    hi = sub(29, hi); // log2 exp in Q2*Q_new
    hi = sub(hi, shl(q_new, 1)); // Q0
    let l_tmp = l_comp(hi, lo); // Q16
    frame.sp_enr = round_word(l_shl(l_tmp, 8)); // Q8 (16+8-16)

    if frame.sp_enr < 0 {
        frame.sp_enr = 0;
    }
    if st.first_cng == 0 || st.old_enr_index < 0 {
        st.lp_sp_enr = frame.sp_enr; // Q8
    } else if l_sub(st.last_core_brate, i32::from(SID_2K40)) > 0
        && (sub(st.last_core, HQ_CORE) == 0 || burst_ho_cnt > 0)
        && sub(st.lp_sp_enr, 1536) < 0
        && sub(sub(frame.sp_enr, st.lp_sp_enr), 1024) > 0
        && sub(frame.sp_enr, 1536) > 0
    {
        st.lp_sp_enr = frame.sp_enr;
        frame.force_cn_step = 1;
    } else {
        // 0.9 and 0.1 in Q15; Q8 (8+15+1-16)
        st.lp_sp_enr = round_word(l_mac(l_mult(29491, st.lp_sp_enr), 3277, frame.sp_enr));
    }
}

/// The two LSP vectors of `count` (a vector every `M` entries of `lsp`) farthest from the typical
/// spectral shape, by the distance `C` of `CNG_enc_fx` (sum of squared deviations of the LSF
/// spacing from the nominal one); the index of the largest first.
fn lsp_outlier_pair(lsp: &[i16], count: i16, l_frame_state: i16) -> [i16; 2] {
    let m = M as usize;
    let mut lsf_tmp = [0i16; M as usize];
    let mut max = [0i32; 2];
    let mut max_idx = [0i16; 2];

    for i in 0..count.max(0) {
        let vector = &lsp[at(i) * m..(at(i) + 1) * m];
        let ftmp;
        let mut tmpv;
        let mut l_tmp;
        if sub(l_frame_state, L_FRAME) == 0 {
            lsp2lsf(vector, &mut lsf_tmp, M, i32::from(INT_FS_FX));
            ftmp = 964; // QX2.56
            tmpv = sub(16384, add(lsf_tmp[m - 1], ftmp)); // QX2.56
            l_tmp = l_mult0(tmpv, tmpv); // QX6.5536
        } else {
            lsp2lsf(vector, &mut lsf_tmp, M, i32::from(INT_FS_16K));
            ftmp = 1205; // QX2.56
            tmpv = sub(20480, add(lsf_tmp[m - 1], ftmp)); // QX2.56
            l_tmp = l_mult0(tmpv, tmpv); // QX6.5536
        }

        tmpv = sub(lsf_tmp[0], ftmp); // QX2.56
        l_tmp = l_mac0(l_tmp, tmpv, tmpv); // QX6.5536
        for j in 0..m - 1 {
            tmpv = sub(sub(lsf_tmp[j + 1], lsf_tmp[j]), ftmp); // QX2.56
            l_tmp = l_mac0(l_tmp, tmpv, tmpv); // QX6.5536
        }

        let distance = mpy_32_16_1(l_tmp, 1928); // QX6.5536

        if l_sub(distance, max[0]) > 0 {
            max[1] = max[0];
            max_idx[1] = max_idx[0];
            max[0] = distance;
            max_idx[0] = i;
        } else if l_sub(distance, max[1]) > 0 {
            max[1] = distance;
            max_idx[1] = i;
        }
    }
    max_idx
}

/// `CNG_enc_fx`, LSP median: in a SID frame the new LSPs are the mean of the history without its
/// two outliers.
fn cng_enc_lsp_median(st: &mut EncoderState, frame: &mut CngFrame, lsp_new: &mut [i16]) {
    let m = M as usize;
    let max_idx = lsp_outlier_pair(&st.cng_lsp_hist, st.cng_hist_size, st.l_frame);

    for i in 0..m {
        let mut l_tmp = 0;
        for j in 0..at(st.cng_hist_size) {
            l_tmp = l_add(l_tmp, l_deposit_l(st.cng_lsp_hist[j * m + i])); // Q15
        }

        l_tmp = l_sub(
            l_tmp,
            l_add(
                l_deposit_l(st.cng_lsp_hist[at(max_idx[0]) * m + i]),
                l_deposit_l(st.cng_lsp_hist[at(max_idx[1]) * m + i]),
            ),
        ); // Q15
        let tmpv = div_s(1, sub(st.cng_hist_size, 2)); // Q15
        l_tmp = mpy_32_16_1(l_tmp, tmpv); // Q15
        lsp_new[i] = extract_l(l_tmp); // Q15
    }
    frame.max_idx1 = max_idx;
}

/// The index into the attenuation tables for the CNG mode (`0..=4`).
fn cng_mode_index(cng_mode: i16) -> usize {
    at(cng_mode).min(4)
}

/// `CNG_enc_fx`, CNG spectral envelope update: smooth the CNG LSPs towards the new ones within a
/// SID period; for the first SID after an active burst rebuild the hangover history from the
/// circular buffer and average the stored hangover frames.
fn cng_enc_lsp_update(
    st: &mut EncoderState,
    frame: &mut CngFrame,
    l_frame: i16,
    lsp_new: &[i16],
    allow_cn_step: &mut i16,
    burst_ho_cnt: i16,
) {
    if l_sub(st.last_core_brate, i32::from(SID_2K40)) <= 0 {
        // Reset hangover counter if not first SID period
        if l_sub(st.core_brate, i32::from(FRAME_NO_DATA)) > 0 {
            st.num_ho = 0;
        }
        // Update LSPs if last SID energy not outlier or insufficient number of hangover frames
        if sub(st.num_ho, 3) < 0 || l_sub(mult_32_16(st.enew, 21845), st.lp_ener) < 0 {
            for i in 0..M as usize {
                // AR low-pass filter
                st.lsp_cng[i] = mac_r(
                    l_mult(CNG_ISF_FACT_FX, st.lsp_cng[i]),
                    (32768 - i32::from(CNG_ISF_FACT_FX)) as i16,
                    lsp_new[i],
                );
                // Q15 (15+15+1-16)
            }
        }
    } else {
        // Update CNG_mode if allowed
        if (st.opt_amr_wb != 0 || sub(st.bwidth, WB) == 0)
            && (st.first_cng == 0 || sub(st.act_cnt2, MIN_ACT_CNG_UPD) >= 0)
        {
            if l_sub(st.last_active_brate, i32::from(ACELP_16K40)) > 0 {
                st.cng_mode = -1;
            } else if l_sub(st.last_active_brate, i32::from(ACELP_13K20)) > 0 {
                st.cng_mode = 4;
            } else if l_sub(st.last_active_brate, i32::from(ACELP_9K60)) > 0 {
                st.cng_mode = 3;
            } else if l_sub(st.last_active_brate, i32::from(ACELP_8K00)) > 0 {
                st.cng_mode = 2;
            } else if l_sub(st.last_active_brate, i32::from(ACELP_7K20)) > 0 {
                st.cng_mode = 1;
            } else {
                st.cng_mode = 0;
            }
        }

        cng_enc_burst_history(st, l_frame, burst_ho_cnt);

        if burst_ho_cnt > 0 {
            // *allow_cn_step |= (ho_ener_hist[ho_hist_ptr] > 4 * lp_ener)
            let mut l_tmp1 = l_shr(st.ho_ener_hist[at(st.ho_hist_ptr)], 2);
            l_tmp1 = l_sub(l_tmp1, st.lp_ener);

            if l_tmp1 > 0 {
                *allow_cn_step |= 1;
            }
        }
        if *allow_cn_step == 0 && st.ho_hist_size > 0 {
            cng_enc_hangover_average(st, frame, lsp_new);
        } else {
            // use newly analyzed ISFs
            copy(lsp_new, &mut st.lsp_cng, M);
        }
    }
}

/// `CNG_enc_fx`, first SID after an active burst: move the burst's hangover frames from the
/// circular buffers into the hangover history, converting their LSPs to this frame's rate.
fn cng_enc_burst_history(st: &mut EncoderState, l_frame: i16, burst_ho_cnt: i16) {
    let m = M as usize;
    // If first sid after active burst update LSF history from circ buffer
    st.act_cnt = 0;
    let mut s_ptr = add(sub(st.ho_circ_ptr, burst_ho_cnt), 1);

    if s_ptr < 0 {
        s_ptr = add(s_ptr, st.ho_circ_size);
    }

    let mut ll = burst_ho_cnt;
    while ll > 0 {
        st.ho_hist_ptr = add(st.ho_hist_ptr, 1);
        if sub(st.ho_hist_ptr, HO_HIST_SIZE) == 0 {
            st.ho_hist_ptr = 0;
        }

        // Conversion between 12.8k and 16k LSPs
        if sub(l_frame, L_FRAME) == 0 && sub(st.ho_16k_lsp[at(s_ptr)], 1) == 0 {
            // Conversion from 16k LPSs to 12k8
            let _ = lsp_convert_poly(&mut st.ho_lsp_circ[at(s_ptr) * m..], l_frame, 0);
        } else if sub(l_frame, L_FRAME16K) == 0 && st.ho_16k_lsp[at(s_ptr)] == 0 {
            // 16k LSPs already converted and stored, just copy to the other buffer
            let (from, to) = (at(s_ptr) * m, at(s_ptr) * m + m);
            st.ho_lsp_circ[from..to].copy_from_slice(&st.ho_lsp_circ2[from..to]);
        }
        // update the circular buffers
        let (from, to) = (at(s_ptr) * m, at(st.ho_hist_ptr) * m);
        st.ho_lsp_hist[to..to + m].copy_from_slice(&st.ho_lsp_circ[from..from + m]);
        st.ho_ener_hist[at(st.ho_hist_ptr)] = st.ho_ener_circ[at(s_ptr)];
        st.ho_sid_bw = l_shl(st.ho_sid_bw & 0x3fff_ffff, 1);
        let envelope = NUM_ENV_CNG as usize;
        let (from, to) = (at(s_ptr) * envelope, at(st.ho_hist_ptr) * envelope);
        st.ho_env_hist[to..to + envelope].copy_from_slice(&st.ho_env_circ[from..from + envelope]);

        st.ho_hist_size = add(st.ho_hist_size, 1);
        if sub(st.ho_hist_size, HO_HIST_SIZE) > 0 {
            st.ho_hist_size = HO_HIST_SIZE;
        }

        s_ptr = add(s_ptr, 1);

        if sub(s_ptr, st.ho_circ_size) == 0 {
            s_ptr = 0;
        }
        ll -= 1;
    }
}

/// `CNG_enc_fx`, hangover averaging: average the energy, LSPs and envelope of the hangover frames
/// whose energy is close below the last one (without their outliers) into `lp_ener`, `lsp_cng`
/// and `lp_env`.
fn cng_enc_hangover_average(st: &mut EncoderState, frame: &mut CngFrame, lsp_new: &[i16]) {
    let m = M as usize;
    let envelope = NUM_ENV_CNG as usize;
    let mut tmp = [0i16; HO_HIST_SIZE as usize * M as usize];
    let mut tmp_env = [0i32; HO_HIST_SIZE as usize * NUM_ENV_CNG as usize];
    let mut lsp_tmp = [0i16; M as usize];

    // Use average of energies below last energy
    let mut ptr = st.ho_hist_ptr;
    tmp[..m].copy_from_slice(&st.ho_lsp_hist[at(ptr) * m..at(ptr) * m + m]);
    let mut m1: i16 = 0;
    if st.ho_sid_bw & 0x1 == 0 {
        tmp_env[..envelope]
            .copy_from_slice(&st.ho_env_hist[at(ptr) * envelope..at(ptr) * envelope + envelope]);
        m1 = 1;
    }
    let mut l_enr = mult_32_16(st.ho_ener_hist[at(ptr)], W_DTX_HO_FX[0]); // Q6+15-15->Q6

    let mut weights = W_DTX_HO_FX[0]; // Q15

    frame.m = 1;
    for k in 1..st.ho_hist_size {
        ptr = sub(ptr, 1);
        if ptr < 0 {
            ptr = HO_HIST_SIZE - 1;
        }

        if l_sub(
            mult_32_16(
                st.ho_ener_hist[at(ptr)],
                crate::evs::cnst::ONE_OVER_BUF_H_NRG_FX,
            ),
            st.ho_ener_hist[at(st.ho_hist_ptr)],
        ) < 0
            && l_sub(
                st.ho_ener_hist[at(ptr)],
                mult_32_16(
                    st.ho_ener_hist[at(st.ho_hist_ptr)],
                    crate::evs::cnst::BUF_L_NRG_FX,
                ),
            ) > 0
        {
            // enr += W_DTX_HO[k] * ho_ener_hist[ptr]
            let l_tmp1 = mult_32_16(st.ho_ener_hist[at(ptr)], W_DTX_HO_FX[at(k)]); // Q6+15-15->Q6
            l_enr = l_add(l_enr, l_tmp1); // Q6

            // weights += W_DTX_HO[k]
            weights = add(weights, W_DTX_HO_FX[at(k)]); // Q15

            let to = at(frame.m) * m;
            tmp[to..to + m].copy_from_slice(&st.ho_lsp_hist[at(ptr) * m..at(ptr) * m + m]);
            if st.ho_sid_bw & l_shl(0x1, k) == 0 {
                let to = at(m1) * envelope;
                tmp_env[to..to + envelope].copy_from_slice(
                    &st.ho_env_hist[at(ptr) * envelope..at(ptr) * envelope + envelope],
                );
                m1 = add(m1, 1);
            }
            frame.m = add(frame.m, 1);
        }
    }

    // enr /= weights
    let exp = norm_s(weights);
    let tmp1 = div_s(shl(1, sub(14, exp)), weights); // Q(15+14-exp-15)
    let l_tmp1 = mult_32_16(l_enr, tmp1); // Q(14-exp+6-15)->Q(5-exp)
    l_enr = l_shl(l_tmp1, add(exp, 1)); // Q6

    st.lp_ener = l_enr; // Q6

    let count = frame.m;
    let max_idx = lsp_outlier_pair(&tmp, count, st.l_frame);

    if sub(count, 1) == 0 {
        lsp_tmp.copy_from_slice(&tmp[..m]);
    } else if sub(count, 4) < 0 {
        for i in 0..m {
            let mut l_tmp = l_deposit_l(0);
            for j in 0..at(count) {
                l_tmp = l_add(l_tmp, l_deposit_l(tmp[j * m + i]));
            }

            l_tmp = l_sub(l_tmp, l_deposit_l(tmp[at(max_idx[0]) * m + i]));
            let tmpv = div_s(1, sub(count, 1)); // Q15
            l_tmp = mpy_32_16_1(l_tmp, tmpv); // Q15
            lsp_tmp[i] = extract_l(l_tmp); // Q15
        }
    } else {
        for i in 0..m {
            let mut l_tmp = l_deposit_l(0);
            for j in 0..at(count) {
                l_tmp = l_add(l_tmp, l_deposit_l(tmp[j * m + i]));
            }

            l_tmp = l_sub(
                l_tmp,
                l_add(
                    l_deposit_l(tmp[at(max_idx[0]) * m + i]),
                    l_deposit_l(tmp[at(max_idx[1]) * m + i]),
                ),
            ); // Q15
            let tmpv = div_s(1, sub(count, 2)); // Q15
            l_tmp = mpy_32_16_1(l_tmp, tmpv); // Q15
            lsp_tmp[i] = extract_l(l_tmp); // Q15
        }
    }

    let mut dist: i16 = 0; // Q15
    let mut max_dev: i16 = 0; // Q15
    for i in 0..m {
        let dev = abs_s(sub(lsp_tmp[i], lsp_new[i])); // Q15
        dist = add(dist, dev); // Q15
        if sub(dev, max_dev) > 0 {
            max_dev = dev;
        }
    }

    if sub(dist, 13107) > 0 || sub(max_dev, 3277) > 0 {
        st.lsp_cng[..m].copy_from_slice(&lsp_tmp); // Q15
    } else {
        for i in 0..m {
            // AR low-pass filter
            st.lsp_cng[i] = add(mult_r(26214, lsp_tmp[i]), mult_r(6554, lsp_new[i]));
        }
    }
    if m1 > 0 {
        let mut env = [0i32; NUM_ENV_CNG as usize];
        for i in 0..envelope {
            let mut l_tmp = l_deposit_l(0);
            for j in 0..at(m1) {
                // env[i] += tmp_env[j*NUM_ENV_CNG+i]
                l_tmp = l_add(l_tmp, tmp_env[j * envelope + i]);
            }
            // env[i] /= (float)m1; env[i] = env[i] - 2*lp_ener
            if sub(m1, 1) == 0 {
                l_tmp = l_sub(l_tmp, l_add(st.lp_ener, st.lp_ener));
            } else {
                let tmp1 = div_s(1, m1);
                l_tmp = mult_32_16(l_tmp, tmp1);
                l_tmp = l_sub(l_tmp, l_add(st.lp_ener, st.lp_ener));
            }

            env[i] = l_tmp;
        }
        st.lp_env.copy_from_slice(&env);
    }
}

/// `CNG_enc_fx`, residual analysis: `A(z)` of the CNG LSPs for every subframe, the residual of
/// the speech through it, the residual's spectral envelope (20 bands, Q6, kept in the history) and
/// its log2 energy `enr` (Q8, kept in the history too).
fn cng_enc_residual_analysis(
    st: &mut EncoderState,
    frame: &mut CngFrame,
    l_frame: i16,
    aq: &mut [i16],
    speech: &[i16],
    speech_at: usize,
    q_new: i16,
) {
    let mut res = [0i16; L_FRAME16K as usize];
    let mut res1 = [0i16; L_FRAME16K as usize];
    let mut fft_io = [0i16; L_FRAME16K as usize];

    if st.opt_amr_wb != 0 {
        e_lpc_f_isp_a_conversion(&st.lsp_cng, aq, M);
    } else {
        e_lpc_f_lsp_a_conversion(&st.lsp_cng, aq, M); // Find A(z) (not interpolated)
    }

    let tmp_loop = shr(l_frame, 6);
    let order = M as usize + 1;
    for i in 1..at(tmp_loop) {
        aq.copy_within(0..order, i * order);
    }

    // Find residual signal: calculate the residual signal
    residu3(aq, speech, speech_at, &mut res, l_frame, 0);
    res1[..at(l_frame)].copy_from_slice(&res[..at(l_frame)]);
    if sub(st.bwidth, NB) != 0 {
        let ftmp = if sub(st.bwidth, WB) == 0 && st.cng_mode >= 0 {
            HO_ATT_FX[cng_mode_index(st.cng_mode)]
        } else {
            19661
        };

        frame.att = mult(ftmp, 5461); // Q15
        let l_tmp = l_mult(frame.att, 8); // Q16
        let mut tmp1 = extract_l(l_shr(l_tmp, 2)); // Q14
        tmp1 = add(16384, tmp1);
        frame.att = div_s(16374, tmp1); // Q15

        if sub(frame.att, ftmp) < 0 {
            frame.att = ftmp;
        }

        for value in &mut res1[..at(st.l_frame)] {
            // res1[i] *= att
            *value = mult(*value, frame.att); // Q_new
        }
        frame.att = shr(frame.att, 7); // Q8
    }

    // calculate the spectrum of residual signal
    fft_io[..at(st.l_frame)].copy_from_slice(&res1[..at(st.l_frame)]);

    if sub(st.l_frame, L_FRAME16K) == 0 {
        // the reference's exc_mem2 argument is the state's own
        let _ = modify_fs_in_place(&mut fft_io, L_FRAME16K, 16000, 12800, &mut st.exc_mem2, 0);
    }

    fft_rel(&mut fft_io, L_FFT, LOG2_L_FFT);
    let (mut pt_r, mut pt_i) = (1usize, L_FFT as usize - 1);
    for env in &mut frame.env {
        // env[i] = 2.0f*(*ptR * *ptR + *ptI * *ptI)/L_FFT
        let mut l_tmp = l_mult(fft_io[pt_r], fft_io[pt_r]); // 2*Q_new+1
        l_tmp = l_add(l_tmp, l_mult(fft_io[pt_i], fft_io[pt_i])); // 2*Q_new+1
        l_tmp = l_add(l_tmp, l_tmp); // 2*Q_new+1
        l_tmp = mult_32_16(l_tmp, 128); // 2*Q_new+1
        let tmp1 = add(add(q_new, q_new), 1);
        *env = l_shr(l_tmp, sub(tmp1, 6)); // Q6
        pt_r += 1;
        pt_i -= 1;
    }

    let envelope = NUM_ENV_CNG as usize;
    let to = at(st.cng_hist_ptr) * envelope;
    st.cng_res_env[to..to + envelope].copy_from_slice(&frame.env);

    // calculate the residual signal energy: enr = dotp(res, res, L_frame) / L_frame
    let mut maxv: i16 = 0;
    for &value in &res[..at(st.l_frame)] {
        maxv = maxv.max(abs_s(value));
    }
    let scale = norm_s(maxv);
    let mut pt_res = 0;
    let mut l_ener = l_deposit_l(1);
    if sub(l_frame, L_FRAME) == 0 {
        for _ in 0..128 {
            let mut tmpv = shl(res[pt_res], scale);
            let mut l_tmp = l_mult0(tmpv, tmpv);
            pt_res += 1;
            tmpv = shl(res[pt_res], scale);
            l_tmp = l_mac0(l_tmp, tmpv, tmpv); // 2*(Q_new+scale)
            pt_res += 1;
            // 2*(Q_new+scale)+1, divide by L_frame done here
            l_ener = l_add(l_ener, l_shr(l_tmp, 7));
        }
    } else {
        // L_FRAME16k
        for _ in 0..160 {
            let mut tmpv = shl(res[pt_res], scale);
            let mut l_tmp = l_mult0(tmpv, tmpv);
            pt_res += 1;
            tmpv = shl(res[pt_res], scale);
            l_tmp = l_mac0(l_tmp, tmpv, tmpv); // 2*(Q_new+scale)
            pt_res += 1;
            // 2*(Q_new+scale)+15+1-16+1, divide by L_frame done here; 256/320, Q15
            l_ener = l_add(l_ener, l_shr(mult_32_16(l_tmp, 26214), 7));
        }
    }
    // convert log2 of residual signal energy: enr = log10(enr + 0.1f) / log10(2.0f)
    let mut hi = norm_l(l_ener);
    let lo = log2_norm_lc(l_shl(l_ener, hi));
    hi = sub(29, hi); // log2 exp in Q2*(Q_new+scale)
    hi = sub(hi, shl(add(q_new, scale), 1)); // Q0
    let l_tmp = l_comp(hi, lo); // Q16
    frame.enr = round_word(l_shl(l_tmp, 8)); // Q8 (16+8-16)

    // update the circular buffer of old energies
    st.cng_ener_hist[at(st.cng_hist_ptr)] = frame.enr; // Q8
}

/// `CNG_enc_fx`, SID frames: average the residual envelope and energy history without outliers,
/// quantise the energy (`IND_ENERGY`) and, in primary-mode SID frames, the envelope against the
/// 64-entry details codebook (`IND_CNG_ENV1`), and record the frame in the hangover history.
fn cng_enc_quantise_energy(
    st: &mut EncoderState,
    frame: &mut CngFrame,
    l_frame: i16,
    lsp_new: &[i16],
    allow_cn_step: i16,
    q_env: &mut [i32],
) {
    let envelope = NUM_ENV_CNG as usize;
    if sub(st.cng_cnt, sub(st.cng_hist_size, 1)) >= 0 {
        cng_enc_average_history(st, frame);
    }
    // decrease the energy in case of WB input
    if sub(st.bwidth, NB) != 0 {
        if sub(st.bwidth, WB) == 0 {
            if st.cng_mode >= 0 {
                // Bitrate adapted attenuation
                frame.att = ENR_ATT_FX[cng_mode_index(st.cng_mode)];
            } else {
                // Use least attenuation for higher bitrates
                frame.att = ENR_ATT_FX[4];
            }
        } else {
            frame.att = 384; // Q8
        }
        frame.enr = sub(frame.enr, frame.att);
    }
    // intialize the energy quantization parameters
    let (step, step_inv, maxl, num_bits): (i16, i16, i16, i16) = if st.opt_amr_wb == 0 {
        (
            crate::evs::cnst::STEP_SID_FX,
            crate::evs::cnst::ISTEP_SID_FX,
            127,
            7,
        )
    } else {
        (
            crate::evs::cnst::STEP_AMR_WB_SID_FX,
            crate::evs::cnst::ISTEP_AMR_WB_SID_FX,
            63,
            6,
        )
    };

    // calculate the energy quantization index
    let mut enr_index = add(frame.enr, 512); // enr + 2.0, Q8(2.0)
    enr_index = extract_l(l_shr(l_mult0(enr_index, step), 12 + 8)); // Q0 (8+12-(8+12))

    // limit the energy quantization index
    enr_index = enr_index.min(maxl);
    enr_index = enr_index.max(0);

    // allow only slow energy increase
    if st.old_enr_index >= 0 && sub(enr_index, add(st.old_enr_index, MAX_DELTA)) > 0 {
        if allow_cn_step != 0 {
            // 0.85 in Q15
            let tmp1 = mult(27853, sub(enr_index, st.old_enr_index));
            enr_index = add(st.old_enr_index, tmp1);
        } else {
            enr_index = add(st.old_enr_index, MAX_DELTA);
        }
    }
    st.old_enr_index = enr_index;

    push_indice(st, IND_ENERGY, enr_index as u16, num_bits);
    if enr_index == 0 {
        enr_index = -5;
    }
    // Find quantized energy
    // *Enew = (float)enr_index / step - 2.0; *Enew = (float)pow(2.0, *Enew)
    let l_tmp = l_mult(enr_index, step_inv); // Q16(0+15+1)
                                             // substract by 2 not done to leave Energy in Q2
    let (hi, lo) = l_extract_lc(l_tmp);
    st.enew = pow2(add(hi, 4), lo); // Q6
    if l_sub(st.core_brate, i32::from(SID_2K40)) == 0 {
        cng_enc_quantise_envelope(st, frame, l_frame, q_env);
    }
    // Update hangover memory during CNG
    if allow_cn_step == 0 && l_sub(mult_32_16(st.enew, 21845), st.lp_ener) < 0 {
        // update the pointer to circular buffer of old LSP vectors
        st.ho_hist_ptr = add(st.ho_hist_ptr, 1);
        if sub(st.ho_hist_ptr, HO_HIST_SIZE) == 0 {
            st.ho_hist_ptr = 0;
        }

        // update the circular buffer of old LSP vectors with the new LSP vector
        let m = M as usize;
        let to = at(st.ho_hist_ptr) * m;
        st.ho_lsp_hist[to..to + m].copy_from_slice(&lsp_new[..m]);

        // update the hangover energy buffer
        st.ho_ener_hist[at(st.ho_hist_ptr)] = st.enew;
        if l_sub(st.core_brate, i32::from(SID_2K40)) == 0 {
            for i in 0..envelope {
                // get quantized envelope: env[i] = pow(2.0f,(enr1 - q_env[i])) + 2*Enew
                let mut l_tmp = l_sub(frame.enr1, q_env[i]); // Q6
                l_tmp = l_shl(l_tmp, 10); // 16
                let (temp_hi, temp_lo) = l_extract_lc(l_tmp);

                let exp_pow = sub(14, temp_hi);
                let l_tmp = pow2(14, temp_lo); // Qexp_pow
                frame.env[i] = l_shl(l_tmp, sub(6, exp_pow)); // Q6
                let l_tmp = l_add(st.enew, st.enew);
                frame.env[i] = l_add(frame.env[i], l_tmp); // Q6
            }
            let to = at(st.ho_hist_ptr) * envelope;
            st.ho_env_hist[to..to + envelope].copy_from_slice(&frame.env);
        }
        st.ho_hist_size = add(st.ho_hist_size, 1);
        if sub(st.ho_hist_size, HO_HIST_SIZE) > 0 {
            st.ho_hist_size = HO_HIST_SIZE;
        }
    }
}

/// `CNG_enc_fx`, SID frames with a full history: average the envelope except the outliers, and
/// the energy history weighted by `W_HIST` (`W_HIST_S` holds the inverse of the weight sums).
fn cng_enc_average_history(st: &mut EncoderState, frame: &mut CngFrame) {
    let envelope = NUM_ENV_CNG as usize;
    // average the envelope except outliers
    for i in 0..envelope {
        let mut l_tmp1 = l_add(frame.env[i], 0);
        for j in 0..at(st.cng_hist_size) {
            l_tmp1 = l_add(l_tmp1, st.cng_res_env[j * envelope + i]);
        }
        let l_tmp = l_add(
            st.cng_res_env[at(frame.max_idx1[0]) * envelope + i],
            st.cng_res_env[at(frame.max_idx1[1]) * envelope + i],
        );
        l_tmp1 = l_sub(l_tmp1, l_tmp);

        // env[i] /= (float)(cng_hist_size - 2)
        let mut tmp1 = sub(st.cng_hist_size, 2);
        if sub(tmp1, 1) > 0 {
            tmp1 = div_s(1, tmp1);
            l_tmp1 = mult_32_16(l_tmp1, tmp1);
        }

        frame.env[i] = l_tmp1;
    }
    // compute average excitation energy
    let mut l_tmp = l_deposit_l(0);
    let mut ptr = st.cng_hist_ptr;

    for k in 0..st.cng_hist_size {
        // enr += W_HIST[k]*cng_ener_hist[ptr]
        l_tmp = l_mac0(l_tmp, W_HIST_FX[at(k)], st.cng_ener_hist[at(ptr)]); // Q24 (8+16)
        ptr = sub(ptr, 1);
        if ptr < 0 {
            // check for circular pointer
            ptr = DTX_HIST_SIZE - 1;
        }
    }
    // Here we want to divide L_tmp by the sum of all the coefs used W_HIST[0..cng_hist_size-1].
    // The table W_HIST_S already contains the inverted sum, W_HIST_S[k] / 4096 =
    // 1 / (W_HIST[0] + ... + W_HIST[k]), which is always > 1 since the sum of the coefs 0..k is
    // always < 1 but > 0; enr is in Q8 since the history buffer constains Q8 energies.
    // `k` is `cng_hist_size` after the loop.
    l_tmp = mult_32_16(l_tmp, W_HIST_S_FX[at(sub(st.cng_hist_size.max(0), 1))]); // Q21 (24+12+1-16)
    l_tmp = l_shl(l_tmp, 3); // Q24
    frame.enr = round_word(l_tmp); // Q8
}

/// `CNG_enc_fx`, primary-mode SID frames: search the details codebook for the envelope, relative
/// to the quantised energy, push its index and return the quantised envelope in `q_env`.
fn cng_enc_quantise_envelope(
    st: &mut EncoderState,
    frame: &mut CngFrame,
    l_frame: i16,
    q_env: &mut [i32],
) {
    // enr1 = log2(Enew*L_frame + 0.1f)
    let mut exp = norm_l(st.enew);
    let mut l_tmp = l_shl(st.enew, exp); // Q(exp+6)
    l_tmp = mult_32_16(l_tmp, shl(l_frame, 5)); // Q(exp+6+5-15=exp-4)
    l_tmp = l_shr(l_tmp, sub(exp, 10)); // Q6

    exp = norm_l(l_tmp);
    let fra = log2_norm_lc(l_shl(l_tmp, exp));
    exp = sub(sub(30, exp), 6);
    l_tmp = l_comp(exp, fra);
    frame.enr1 = l_shr(l_tmp, 10); // Q6

    for i in 0..NUM_ENV_CNG as usize {
        // env[i] -= 2 * Enew
        let mut l_tmp1 = l_add(frame.env[i], 0);
        l_tmp = l_add(st.enew, st.enew);
        l_tmp1 = l_sub(l_tmp1, l_tmp); // Q6

        if l_tmp1 < 0 {
            l_tmp1 = l_deposit_l(6); // (0.1)Q6
        }
        // env[i] = log2(env[i] + 0.1f)
        exp = norm_l(l_tmp1);
        let fra = log2_norm_lc(l_shl(l_tmp1, exp));
        exp = sub(sub(30, exp), 6);
        l_tmp = l_comp(exp, fra);
        l_tmp1 = l_shr(l_tmp, 10); // Q6

        l_tmp = l_shr(l_deposit_l(frame.att), 2); // Q6
        l_tmp1 = l_sub(l_tmp1, l_tmp);

        if l_tmp1 < 0 {
            l_tmp1 = l_deposit_l(0);
        }

        l_tmp1 = l_sub(frame.enr1, l_tmp1);

        frame.env[i] = l_tmp1;
    }

    // codebook search
    let mut min1: i32 = l_add(1_310_588_928, 0); // Q17
    let mut min1_idx: i16 = 0;

    for (i, entry) in CNG_DETAILS_CODEBOOK_FX.iter().enumerate().take(64) {
        let mut d = l_deposit_l(0);
        for j in 0..NUM_ENV_CNG as usize {
            // d += (env[j] - codebook[i][j]) * (env[j] - codebook[i][j])
            l_tmp = l_sub(frame.env[j], l_deposit_l(entry[j])); // Q6
            let exp = norm_l(l_tmp);
            l_tmp = l_shl(l_tmp, exp); // Q(exp+6)
            let tmp1 = extract_h(l_tmp); // Q(exp+6-16)=exp-10
            l_tmp = l_mult(tmp1, tmp1); // Q(2*exp - 19)
            l_tmp = l_shr(l_tmp, sub(add(exp, exp), 36)); // Q17
            d = l_add(d, l_tmp);
        }

        if l_sub(d, min1) < 0 {
            min1 = l_add(d, 0);
            min1_idx = i as i16;
        }
    }
    push_indice(st, IND_CNG_ENV1, min1_idx as u16, 6);
    // get quantized res_env_details
    for i in 0..NUM_ENV_CNG as usize {
        q_env[i] = l_deposit_l(CNG_DETAILS_CODEBOOK_FX[at(min1_idx)][i]);
    }
}

/// `swb_CNG_enc_fx`: the super-wideband part of the comfort noise encoder. In a SID or no-data
/// frame of the LP-based CNG it decides whether to send a SHB SID update (`shb_DTX_fx`) and encodes
/// it (`shb_CNG_encod_fx`); records whether the frame was active for the next one.
/// `shb_speech` is the SHB target signal at 16 kHz (`L_FRAME16k` samples read) and
/// `syn_12k8_16k` the ACELP core synthesis (`L_frame` samples read).
pub fn swb_cng_enc(st: &mut EncoderState, shb_speech: &[i16], syn_12k8_16k: &[i16]) {
    if l_sub(st.core_brate, i32::from(SID_2K40)) == 0 || st.core_brate == i32::from(FRAME_NO_DATA) {
        if sub(st.cng_type, LP_CNG) == 0 {
            // decide if SHB SID encoding or not
            let shb_sid_updt = shb_dtx(st, shb_speech, syn_12k8_16k);

            // SHB CNG encoding
            shb_cng_encod(st, shb_sid_updt);
        }
        st.last_vad = 0;
    } else {
        st.last_vad = 1;
    }
}

/// `shb_CNG_encod_fx`: SID parameters of the SHB signal, `update` being the SID update flag.
fn shb_cng_encod(st: &mut EncoderState, update: i16) {
    if sub(update, 1) == 0 {
        // SHB energy quantization
        let mut idx_ener = shr(add(mult(st.mov_shb_cng_ener, 9797), 1510), 8); // Q0

        if sub(st.bwidth, SWB) < 0 {
            idx_ener = 0;
        }
        if sub(idx_ener, 15) > 0 {
            idx_ener = 15;
        } else {
            idx_ener = idx_ener.max(0);
        }

        push_indice(st, IND_SHB_CNG_GAIN, idx_ener as u16, 4);
        push_indice(st, IND_SID_BW, 1, 1);
        st.nb_bits_tot = sub(st.nb_bits_tot, st.ind_list[at(IND_CNG_ENV1)].nb_bits);
        st.ind_list[at(IND_CNG_ENV1)].nb_bits = -1;
        push_indice(st, IND_UNUSED, 0, 2);
        st.ho_sid_bw = l_shl(st.ho_sid_bw & 0x3fff_ffff, 1);
        st.ho_sid_bw |= 0x1;
    } else if l_sub(st.core_brate, i32::from(SID_2K40)) == 0 {
        st.ho_sid_bw = l_shl(st.ho_sid_bw & 0x3fff_ffff, 1);
        push_indice(st, IND_SID_BW, 0, 1);
    }
}

/// `Round(L_shl(Mpy_32_16(30 - 1 - norm, Log2_norm_lc(L_shl(x, norm)), LG10), 10))`: the energy in
/// `10 log10` as a Q8 value, as `shb_DTX_fx` forms it for both energies.
fn shb_energy_log10_q8(energy: i32) -> i16 {
    let mut exp = norm_l(energy);
    let fra = log2_norm_lc(l_shl(energy, exp));
    exp = sub(30 - 1, exp);
    round_word(l_shl(mpy_32_16(exp, fra, LG10), 10))
}

/// `shb_DTX_fx`: decide whether the SHB SID parameters are sent in this frame (returns the update
/// flag) and track the moving WB and SHB energies behind the decision.
fn shb_dtx(st: &mut EncoderState, shb_speech: &[i16], syn_12k8_16k: &[i16]) -> i16 {
    const HISTORY: usize = (ACELP_LOOK_12K8 as usize + L_SUBFR as usize) * 5 / 4;
    const FRAME: usize = L_FRAME16K as usize;
    let mut shb_old_speech =
        [0i16; (ACELP_LOOK_12K8 as usize + L_SUBFR as usize + L_FRAME as usize) * 5 / 4];
    let mut allow_cn_step = 0i16;

    shb_old_speech[..HISTORY].copy_from_slice(&st.old_speech_shb[..HISTORY]);
    shb_old_speech[HISTORY..HISTORY + FRAME].copy_from_slice(&shb_speech[..FRAME]);
    st.old_speech_shb[..HISTORY].copy_from_slice(&shb_old_speech[FRAME..FRAME + HISTORY]);

    let mut shb_ener = 0i32;
    for &sample in &shb_old_speech[..FRAME] {
        shb_ener = l_mac(shb_ener, sample, sample);
    }
    shb_ener = l_add(mpy_32_16_1(shb_ener, 102), 1); // 102 in Q15, shb_ener in Q1

    let mut wb_ener = 0i32;
    for &sample in &syn_12k8_16k[..at(st.l_frame)] {
        wb_ener = l_mac(wb_ener, sample, sample);
    }
    wb_ener = l_add(mpy_32_16_1(wb_ener, 128), 1); // 128 in Q15, wb_ener in Q1

    let log_wb_ener = shb_energy_log10_q8(wb_ener); // Q8
    let log_shb_ener = sub(shb_energy_log10_q8(shb_ener), 1664); // Q8

    if st.first_cng == 0 {
        st.mov_wb_cng_ener = log_wb_ener;
        st.mov_shb_cng_ener = log_shb_ener;
        st.last_wb_cng_ener = log_wb_ener;
        st.last_shb_cng_ener = log_shb_ener;
    }

    if sub(abs_s(sub(log_wb_ener, st.mov_wb_cng_ener)), 3072) > 0 {
        allow_cn_step = 1;
    }

    if sub(allow_cn_step, 1) == 0 {
        st.mov_wb_cng_ener = log_wb_ener;
        st.mov_shb_cng_ener = log_shb_ener;
    } else {
        let tmp = mult(sub(log_wb_ener, st.mov_wb_cng_ener), 29491); // Q8
        st.mov_wb_cng_ener = add(st.mov_wb_cng_ener, tmp); // Q8

        let tmp = mult(sub(log_shb_ener, st.mov_shb_cng_ener), 8192); // Q8
        st.mov_shb_cng_ener = add(st.mov_shb_cng_ener, tmp); // Q8
    }
    st.shb_no_data_cnt = add(st.shb_no_data_cnt, 1);

    let mut update = 0i16;
    if l_sub(st.core_brate, i32::from(SID_2K40)) == 0 {
        if st.first_cng == 0 || sub(st.last_vad, 1) == 0 || sub(st.shb_no_data_cnt, 100) >= 0 {
            update = 1;
        } else if st.shb_cng_ini_cnt > 0 {
            update = 1;
            st.shb_cng_ini_cnt = sub(st.shb_cng_ini_cnt, 1);
        } else if sub(
            abs_s(sub(
                sub(st.mov_wb_cng_ener, st.mov_shb_cng_ener),
                sub(st.last_wb_cng_ener, st.last_shb_cng_ener),
            )),
            768,
        ) > 0
            || (sub(st.bwidth, SWB) >= 0 && sub(st.last_sid_bwidth, SWB) < 0)
            || (sub(st.bwidth, SWB) < 0 && sub(st.last_sid_bwidth, SWB) >= 0)
        {
            update = 1;
        }
        st.last_sid_bwidth = st.bwidth;
    }

    if sub(update, 1) == 0 {
        st.last_wb_cng_ener = st.mov_wb_cng_ener;
        st.last_shb_cng_ener = st.mov_shb_cng_ener;
        st.shb_no_data_cnt = 0;
    }
    update
}

#[cfg(test)]
mod tests {
    use super::*;

    /// LSPs falling from near 1 to near 0, as a spectral envelope does.
    fn lsp() -> [i16; 16] {
        core::array::from_fn(|i| 32000 - 1900 * i as i16)
    }

    /// An encoder a few frames into a pause.
    fn pausing(core_brate: i16, amr_wb: bool, l_frame: i16) -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.opt_amr_wb = i16::from(amr_wb);
        st.l_frame = l_frame;
        st.bwidth = WB;
        st.core_brate = i32::from(core_brate);
        st.last_core_brate = i32::from(core_brate);
        st.cng_hist_size = DTX_HIST_SIZE;
        st.cng_cnt = DTX_HIST_SIZE;
        st.cng_hist_ptr = 2;
        st.input_fs = 16000;
        st.lsp_old = lsp();
        st.lsp_cng = lsp();
        for i in 0..DTX_HIST_SIZE as usize {
            st.cng_lsp_hist[i * 16..(i + 1) * 16].copy_from_slice(&lsp());
        }
        st.ho_circ_size = HO_HIST_SIZE;
        st
    }

    fn run(
        st: &mut EncoderState,
        l_frame: i16,
        speech: &[i16],
    ) -> Result<([i16; 85], i16, [i32; 20]), CodecError> {
        let mut aq = [0i16; 85];
        let (mut lsp_new, mut lsf_new) = (lsp(), [900i16; 16]);
        let (mut allow_cn_step, mut sid_bw) = (7, -1);
        let mut q_env = [0i32; 20];
        cng_enc(
            st,
            l_frame,
            &mut aq,
            speech,
            16,
            0,
            &mut lsp_new,
            &mut lsf_new,
            &mut allow_cn_step,
            0,
            3,
            &mut q_env,
            &mut sid_bw,
        )?;
        Ok((aq, allow_cn_step, q_env))
    }

    #[test]
    fn a_no_data_frame_does_not_quantise_and_counts_up() {
        let mut st = pausing(FRAME_NO_DATA, false, L_FRAME);
        st.cng_cnt = 1;
        let speech = [0i16; 16 + 256];
        let (aq, allow_cn_step, _) = run(&mut st, L_FRAME, &speech).unwrap();
        assert_eq!(st.cng_cnt, 2);
        assert_eq!(allow_cn_step, 0);
        assert_eq!(st.nb_bits_tot, 0, "no indices for a no-data frame");
        // A(z) of the CNG LSPs, repeated for the four subframes
        assert_eq!(aq[..17], aq[17..34]);
        assert_ne!(aq[0], 0);
    }

    #[test]
    fn an_amr_wb_io_sid_frame_quantises_the_isfs_and_writes_the_energy_and_dithering_bit() {
        // the quantiser is isf_enc_amr_wb (proven bit-exact by its oracle and by the conformance
        // gate): it writes the 28 bits of the SID ISF index before the energy and dithering bits
        let mut st = pausing(SID_1K75, true, L_FRAME);
        let speech: Vec<i16> = (0..16 + 256)
            .map(|i| ((i * 37) % 400) as i16 - 200)
            .collect();
        run(&mut st, L_FRAME, &speech).unwrap();
        // 28 bits of ISF index, 6 of energy index and the dithering bit, which comes last
        assert_eq!(st.nb_bits_tot, 28 + 6 + 1);
        assert_eq!(st.last_ind, IND_DITHERING);
        assert_eq!((st.cng_cnt, st.cng_hist_ptr), (0, -1));
        assert!(st.enew > 0);
    }

    #[test]
    fn a_primary_mode_sid_frame_quantises_the_lsf_with_the_primary_mode_quantiser() {
        let mut st = pausing(SID_2K40, false, L_FRAME);
        st.last_cng_l_frame = 0;
        let speech = [100i16; 16 + 256];
        let result = run(&mut st, L_FRAME, &speech);
        assert!(result.is_ok(), "{result:?}");
        // the LSF indices of the primary-mode quantiser and the energy index were written
        assert!(st.nb_bits_tot > 0);
        assert!(st.enew > 0);
    }

    #[test]
    fn the_outliers_of_the_lsp_history_are_the_vectors_farthest_from_the_nominal_spacing() {
        let mut history = [0i16; 3 * 16];
        for vector in 0..3 {
            history[vector * 16..(vector + 1) * 16].copy_from_slice(&lsp());
        }
        // bunch the lowest LSPs of vector 2 together
        history[2 * 16 + 1] = history[2 * 16];
        let max_idx = lsp_outlier_pair(&history, 3, L_FRAME);
        assert_eq!(max_idx[0], 2);
    }

    #[test]
    fn the_cng_mode_selects_a_table_entry_and_stays_within_the_tables() {
        assert_eq!(cng_mode_index(0), 0);
        assert_eq!(cng_mode_index(4), 4);
        assert_eq!(cng_mode_index(9), 4);
        assert_eq!(cng_mode_index(-1), 0);
    }

    /// A super-wideband encoder in a SID frame of the LP-based CNG.
    fn swb_sid_state() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.l_frame = L_FRAME;
        st.bwidth = SWB;
        st.cng_type = LP_CNG;
        st.core_brate = i32::from(SID_2K40);
        // an empty indice list, as `reset_indices_enc` leaves it
        for indice in st.ind_list.iter_mut() {
            indice.nb_bits = -1;
        }
        st
    }

    #[test]
    fn an_active_frame_only_records_that_it_was_active() {
        let mut st = swb_sid_state();
        st.core_brate = 24400;
        st.last_vad = 0;
        swb_cng_enc(&mut st, &[100; 320], &[100; 320]);
        assert_eq!(st.last_vad, 1);
        assert_eq!(st.nb_bits_tot, 0);
        assert_eq!(st.shb_no_data_cnt, 0);
    }

    #[test]
    fn the_first_sid_frame_sends_the_shb_gain_and_flags_the_bandwidth() {
        let mut st = swb_sid_state();
        swb_cng_enc(&mut st, &[100; 320], &[1000; 320]);
        // first CNG frame: the energies start at the frame's, and the update is sent
        assert_eq!(st.last_vad, 0);
        assert_eq!(st.ho_sid_bw & 1, 1);
        assert_eq!(st.last_sid_bwidth, SWB);
        assert_eq!(st.shb_no_data_cnt, 0);
        assert_eq!(st.ind_list[IND_SHB_CNG_GAIN as usize].nb_bits, 4);
        assert_eq!(st.ind_list[IND_SID_BW as usize].nb_bits, 1);
        assert_eq!(st.ind_list[IND_SID_BW as usize].value, 1);
        assert_eq!(st.ind_list[IND_UNUSED as usize].nb_bits, 2);
        // the primary-mode envelope index is taken back out of the frame
        assert_eq!(st.ind_list[IND_CNG_ENV1 as usize].nb_bits, -1);
    }

    #[test]
    fn a_no_data_frame_counts_towards_the_next_update_without_sending() {
        let mut st = swb_sid_state();
        st.core_brate = i32::from(FRAME_NO_DATA);
        st.first_cng = 1;
        st.mov_wb_cng_ener = 2000;
        st.mov_shb_cng_ener = 1000;
        st.last_wb_cng_ener = 2000;
        st.last_shb_cng_ener = 1000;
        st.shb_no_data_cnt = 3;
        st.ho_sid_bw = 6;
        swb_cng_enc(&mut st, &[100; 320], &[100; 320]);
        assert_eq!(st.last_vad, 0);
        assert_eq!(st.shb_no_data_cnt, 4);
        assert_eq!(st.ho_sid_bw, 6);
        assert_eq!(st.nb_bits_tot, 0);
    }

    #[test]
    fn a_sid_frame_without_an_update_flags_a_narrow_shb_in_the_history() {
        let mut st = swb_sid_state();
        st.first_cng = 1;
        st.last_vad = 0;
        st.last_sid_bwidth = SWB;
        st.shb_cng_ini_cnt = 0;
        st.shb_no_data_cnt = 3;
        // the moving energies sit where the frame's are, so nothing moved enough to send
        let silence = [0i16; 320];
        swb_cng_enc(&mut st, &silence, &silence);
        let (wb, shb) = (st.mov_wb_cng_ener, st.mov_shb_cng_ener);
        st.last_wb_cng_ener = wb;
        st.last_shb_cng_ener = shb;
        st.ho_sid_bw = 0b11;
        st.nb_bits_tot = 0;
        swb_cng_enc(&mut st, &silence, &silence);
        assert_eq!(st.ho_sid_bw, 0b110);
        assert_eq!(st.ind_list[IND_SID_BW as usize].value, 0);
    }
}
