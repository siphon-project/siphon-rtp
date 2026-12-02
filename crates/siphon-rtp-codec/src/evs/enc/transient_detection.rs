//! TS 26.442 `lib_enc/transient_detection.c`: the TCX transient detector (initialisation).
//!
//! The reference's `TransientDetector` and `SubblockEnergies` hold pointers to their siblings in
//! `TransientDetection`; the Rust state keeps those as flags (see the generated
//! `TransientDetector::p_subblock_energies`) and the init functions are handed the sibling a
//! pointer would have led them to.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    ACELP_CORE, ALDO_WINDOW, AMR_WB_CORE, AVG_FLAT_E, FULL_OVERLAP, HALF_OVERLAP, L_FRAME48K,
    MIN_OVERLAP, MODE2, NO_TCX, NRG_CHANGE_E, NSUBBLOCKS, TCX_10, TCX_20, TRANSITION_OVERLAP,
};
use crate::evs::com::basop_util::basop_util_divide3232_uu_1616_scale;
use crate::evs::enc::state::{
    DelayBuffer, EncoderState, SubblockEnergies, TransientDetection, TransientDetector,
};
use crate::itu::basic_ops::{
    add, div_s, l_add, l_deposit_l, l_mac, l_msu, l_mult, l_shl, l_shr, l_sub, round_word, shl,
    shr, sub,
};
use crate::itu::stl2009::{div_l, l_mac0};

/// The function a `TransientDetector` calls to decide whether a subblock holds an attack
/// (`TCheckSubblocksForAttack`). The reference assigns exactly one, `GetAttackForTCXDecision`
/// (`InitTCXTransientDetector`), so the function pointer is this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckSubblocksForAttack {
    /// NULL: the detector is not initialised.
    None,
    /// `GetAttackForTCXDecision`.
    GetAttackForTcxDecision,
}

/// `MIN_BLOCK_ENERGY`
const MIN_BLOCK_ENERGY: i32 = 1;

/// `InitDelayBuffer`: the delay buffer of subblocks of `n_frame_length / NSUBBLOCKS` samples.
fn init_delay_buffer(n_frame_length: i16, n_delay: i16, delay_buffer: &mut DelayBuffer) {
    delay_buffer.n_subblock_size = n_frame_length / NSUBBLOCKS;
    delay_buffer.buffer.fill(0);
    delay_buffer.n_delay = n_delay % delay_buffer.n_subblock_size;
}

/// `InitSubblockEnergies`: the subblock energy history.
fn init_subblock_energies(
    n_delay: i16,
    delay_buffer: &mut DelayBuffer,
    subblock_energies: &mut SubblockEnergies,
) {
    subblock_energies.subblock_nrg.fill(MIN_BLOCK_ENERGY);
    subblock_energies.acc_subblock_nrg.fill(MIN_BLOCK_ENERGY);
    subblock_energies.subblock_nrg_change.fill(0x7fff);
    subblock_energies.n_delay = n_delay / delay_buffer.n_subblock_size;
    subblock_energies.n_partial_delay = n_delay % delay_buffer.n_subblock_size;
    subblock_energies.fac_acc_subblock_nrg = 26624; // 0.8125f Q15: energy accumulation factor
    subblock_energies.fir_state1 = 0;
    subblock_energies.fir_state2 = 0;
    subblock_energies.p_delay_buffer = true;
    delay_buffer.n_delay = delay_buffer.n_delay.max(subblock_energies.n_partial_delay);
}

/// `InitTransientDetector`.
fn init_transient_detector(
    subblock_energies: &mut SubblockEnergies,
    delay_buffer: &DelayBuffer,
    n_delay: i16,
    n_subblocks_to_check: i16,
    check_subblocks_for_attack: CheckSubblocksForAttack,
    attack_ratio_threshold: i16,
    transient_detector: &mut TransientDetector,
) {
    transient_detector.p_subblock_energies = true;
    transient_detector.n_delay =
        (n_delay - subblock_energies.n_partial_delay) / delay_buffer.n_subblock_size;
    subblock_energies.n_delay = subblock_energies.n_delay.max(transient_detector.n_delay);
    transient_detector.n_subblocks_to_check = n_subblocks_to_check;
    transient_detector.check_subblocks_for_attack = check_subblocks_for_attack;
    transient_detector.attack_ratio_threshold = attack_ratio_threshold;
    transient_detector.b_is_attack_present = 0; // FALSE
    transient_detector.attack_index = -1;
}

/// `InitTransientDetection`: the TCX short / long transient detector for frames of
/// `n_frame_length` samples and an MDCT delay of `n_tcx_delay` samples. `n_frame_length` must be a
/// positive multiple of `NSUBBLOCKS` (the reference asserts it).
pub fn init_transient_detection(
    n_frame_length: i16,
    n_tcx_delay: i16,
    transient_detection: &mut TransientDetection,
) {
    // Init the delay buffer.
    init_delay_buffer(
        n_frame_length,
        n_tcx_delay,
        &mut transient_detection.delay_buffer,
    );
    // Init a subblock energies buffer used for the TCX Short/Long decision.
    init_subblock_energies(
        n_tcx_delay,
        &mut transient_detection.delay_buffer,
        &mut transient_detection.subblock_energies,
    );
    // Init the TCX Short/Long transient detector (`InitTCXTransientDetector`).
    init_transient_detector(
        &mut transient_detection.subblock_energies,
        &transient_detection.delay_buffer,
        n_tcx_delay,
        NSUBBLOCKS,
        CheckSubblocksForAttack::GetAttackForTcxDecision,
        17408, // 8.5f / (1 << ATTACKTHRESHOLD_E), Q15
        &mut transient_detection.transient_detector,
    );
    // We need two past subblocks for the TCX TD and NSUBBLOCKS+1 for the temporal flatness measure
    // for the TCX LTP.
    transient_detection.subblock_energies.n_delay = transient_detection
        .subblock_energies
        .n_delay
        .wrapping_add(NSUBBLOCKS + 1);
}

/// `ATTACKTHRESHOLD_E`: exponent of the attack threshold
const ATTACKTHRESHOLD_E: i16 = 4;
/// `SUBBLOCK_NRG_E`: exponent of the subblock energies and accumulated subblock energies
const SUBBLOCK_NRG_E: i16 = 4;
/// `SUBBLOCK_NRG_CHANGE_E`: exponent of the subblock energy change
const SUBBLOCK_NRG_CHANGE_E: i16 = NRG_CHANGE_E;

/// `GetAttackForTCXDecision`: whether there is an attack in a subblock, for the TCX long / short
/// decision. `subblock_nrg[at..]` and `acc_subblock_nrg[at..]` are the reference's
/// `pSubblockNrg` / `pAccSubblockNrg` (the function reads two entries before them: `at >= 2`).
/// It is assumed that the delay of the MDCT overlap was not taken into account, so that the last
/// subblock corresponds to the newest input subblock. Returns `(bIsAttackPresent, attackIndex)`.
fn get_attack_for_tcx_decision(
    subblock_nrg: &[i32],
    acc_subblock_nrg: &[i32],
    at: usize,
    attack_ratio_threshold: i16,
) -> (i16, i16) {
    // attackRatioThreshold_1_5 = attackRatioThreshold * 1.5, exponent is ATTACKTHRESHOLD_E + 1
    let attack_ratio_threshold_1_5 = add(
        shr(attack_ratio_threshold, 2),
        shr(attack_ratio_threshold, 1),
    );

    let mut b_is_attack_present: i16 = 0; // FALSE
    let mut attack_index: i16 = 0;

    // Search for the last attack in the subblocks
    if l_sub(
        l_shr(subblock_nrg[at - 1], ATTACKTHRESHOLD_E),
        mpy_32_16_1(acc_subblock_nrg[at - 1], attack_ratio_threshold),
    ) > 0
        || l_sub(
            l_shr(subblock_nrg[at - 2], ATTACKTHRESHOLD_E),
            mpy_32_16_1(acc_subblock_nrg[at - 2], attack_ratio_threshold),
        ) > 0
    {
        b_is_attack_present = 1;
    }

    for i in 0..NSUBBLOCKS {
        let index = at + i as usize;
        if l_sub(
            l_shr(subblock_nrg[index], ATTACKTHRESHOLD_E),
            mpy_32_16_1(acc_subblock_nrg[index], attack_ratio_threshold),
        ) > 0
        {
            if i < 6 {
                b_is_attack_present = 1;
            }
            if sub(attack_index, 2) != 0 && sub(attack_index, 6) != 0 {
                attack_index = i;
            }
        } else if l_sub(
            l_shr(subblock_nrg[index], 1 + ATTACKTHRESHOLD_E),
            mpy_32_16_1(subblock_nrg[index - 1], attack_ratio_threshold_1_5),
        ) > 0
            && l_sub(
                l_shr(subblock_nrg[index], 1 + ATTACKTHRESHOLD_E),
                mpy_32_16_1(subblock_nrg[index - 2], attack_ratio_threshold_1_5),
            ) > 0
        {
            // no attack, but set index anyway in case of strong energy increase
            if sub(attack_index, 2) != 0 && sub(attack_index, 6) != 0 {
                attack_index = i;
            }
        }
    }

    // avoid post-echos on click sounds (very short transients) due to TNS aliasing
    if sub(attack_index, 4) == 0 {
        attack_index = 7;
    }
    if sub(attack_index, 5) == 0 {
        attack_index = 6;
    }

    (b_is_attack_present, attack_index)
}

/// `GetTCXAvgTemporalFlatnessMeasure`: the average of the temporal energy change over the last
/// `n_current_subblocks + n_prev_subblocks` subblocks, with exponent `AVG_FLAT_E`.
pub fn get_tcx_avg_temporal_flatness_measure(
    transient_detection: &TransientDetection,
    n_current_subblocks: i16,
    n_prev_subblocks: i16,
) -> i16 {
    let transient_detector = &transient_detection.transient_detector;
    let subblock_energies = &transient_detection.subblock_energies;
    let n_delay = transient_detector.n_delay;
    let n_relative_delay = sub(subblock_energies.n_delay, n_delay);
    let n_tot_blocks = add(n_current_subblocks, n_prev_subblocks);
    // the reference asserts nTotBlocks > 0, nPrevSubblocks <= nRelativeDelay and
    // nCurrentSubblocks <= NSUBBLOCKS + nDelay

    let first = sub(n_relative_delay, n_prev_subblocks) as usize;
    let mut sum_temp_flatness = l_deposit_l(0);
    for i in 0..n_tot_blocks as usize {
        sum_temp_flatness = l_add(
            sum_temp_flatness,
            l_deposit_l(subblock_energies.subblock_nrg_change[first + i]),
        );
    }

    // exponent = AVG_FLAT_E
    div_l(
        l_shl(
            sum_temp_flatness,
            16 - 15 + SUBBLOCK_NRG_CHANGE_E - AVG_FLAT_E,
        ),
        n_tot_blocks,
    )
}

/// `GetTCXMaxenergyChange` (`tcx_ltp_enc.c`): the maximum of the temporal energy change over the
/// last `n_current_subblocks + n_prev_subblocks` subblocks, with exponent `NRG_CHANGE_E`. In a
/// frame with an attack (or TCX-10) the subblocks after the energy peak are dropped when the
/// energy does not decrease much behind it.
pub fn get_tcx_maxenergy_change(
    transient_detection: &TransientDetection,
    is_tcx10: i8,
    n_current_subblocks: i16,
    n_prev_subblocks: i16,
) -> i16 {
    let transient_detector = &transient_detection.transient_detector;
    let subblock_energies = &transient_detection.subblock_energies;
    let n_delay = transient_detector.n_delay;
    let n_relative_delay = sub(subblock_energies.n_delay, n_delay);
    let mut n_tot_blocks = n_current_subblocks + n_prev_subblocks;
    let mut max_energy_change: i16 = 0; // 0.0 Q7

    let first = (n_relative_delay - n_prev_subblocks) as usize;

    if transient_detector.b_is_attack_present != 0 || is_tcx10 != 0 {
        // frame is TCX-10
        let nrg =
            &subblock_energies.subblock_nrg[sub(n_relative_delay, n_prev_subblocks) as usize..];
        let mut idx_max: i16 = 0;
        let mut nrg_max = l_add(nrg[0], 0);

        // find subblock with maximum energy
        for i in 1..n_tot_blocks {
            if l_sub(nrg_max, nrg[i as usize]) < 0 {
                idx_max = i;
            }
            nrg_max = nrg_max.max(nrg[i as usize]);
        }

        let mut nrg_min = l_add(nrg_max, 0);

        // find minimum energy after maximum
        for i in idx_max + 1..n_tot_blocks {
            nrg_min = nrg_min.min(nrg[i as usize]);
        }

        // lower maxEnergyChange if energy doesn't decrease much after energy peak
        // if (nrgMin > 0.375 * nrgMax)
        if 0 > l_sub(mpy_32_16_1(nrg_max, 12288 /* 0.375 Q15 */), nrg_min) {
            n_tot_blocks = sub(idx_max, 3);
        }
    }

    for i in 0..n_tot_blocks.max(0) as usize {
        max_energy_change = max_energy_change.max(subblock_energies.subblock_nrg_change[first + i]);
    }

    max_energy_change
}

/// `InlineFilter`: `0.375 * in_value - 0.5 * fir_state1 + 0.125 * fir_state2`
fn inline_filter(in_value: i16, fir_state1: i16, fir_state2: i16) -> i32 {
    l_msu(
        l_mac(
            l_mult(fir_state2, 4096 /* 0.125 Q15 */),
            in_value,
            12288, /* 0.375 Q15 */
        ),
        fir_state1,
        16384, /* 0.5 Q15 */
    )
}

/// `HighPassFilter`: the three tap high-pass filter of the transient detector over `length`
/// samples of `input`; `fir_state1` / `fir_state2` are the last and second last input samples of
/// the previous call.
fn high_pass_filter(
    input: &[i16],
    length: i16,
    fir_state1: &mut i16,
    fir_state2: &mut i16,
    output: &mut [i16],
) {
    output[0] = round_word(inline_filter(input[0], *fir_state1, *fir_state2));
    output[1] = round_word(inline_filter(input[1], input[0], *fir_state1));
    for i in 2..length as usize {
        output[i] = round_word(inline_filter(input[i], input[i - 1], input[i - 2]));
    }

    // update filter states: shift time samples through delay line
    *fir_state2 = input[length as usize - 2];
    *fir_state1 = input[length as usize - 1];
}

/// `RunTransientDetector`: run the attack check of the detector on the subblock energies.
fn run_transient_detector(transient_detection: &mut TransientDetection) {
    let transient_detector = &mut transient_detection.transient_detector;
    let subblock_energies = &transient_detection.subblock_energies;
    let attack_ratio_threshold = transient_detector.attack_ratio_threshold;
    let n_delay = transient_detector.n_delay;
    let n_relative_delay = subblock_energies.n_delay - n_delay;

    match transient_detector.check_subblocks_for_attack {
        CheckSubblocksForAttack::GetAttackForTcxDecision => {
            let (b_is_attack_present, attack_index) = get_attack_for_tcx_decision(
                &subblock_energies.subblock_nrg,
                &subblock_energies.acc_subblock_nrg,
                n_relative_delay as usize,
                attack_ratio_threshold,
            );
            transient_detector.b_is_attack_present = b_is_attack_present;
            transient_detector.attack_index = attack_index;
        }
        // the reference asserts the function is set; an uninitialised detector has none to run
        CheckSubblocksForAttack::None => {}
    }
}

/// `UpdateDelayBuffer`: keep the newest `nDelay` samples of `input` for the next frame, when the
/// frame is complete.
fn update_delay_buffer(input: &[i16], n_samples_available: i16, delay_buffer: &mut DelayBuffer) {
    let n_delay = delay_buffer.n_delay;

    // If this is not the last frame
    if n_samples_available == NSUBBLOCKS * delay_buffer.n_subblock_size {
        // Store the newest samples into the delay buffer
        for i in 0..n_delay {
            delay_buffer.buffer[i as usize] = input[(i + n_samples_available - n_delay) as usize];
        }
    }
}

/// `UpdatedAndStoreAccWindowNrg`: store the accumulated energy at `acc[out]` and update the one at
/// `acc[tmp]`: the maximum of the new window energy and the decayed accumulated energy.
fn updated_and_store_acc_window_nrg(
    new_window_nrg_f: i32,
    acc_subblock_nrg: &mut [i32],
    tmp: usize,
    fac_acc_subblock_nrg: i16,
    out: usize,
) {
    // Store the accumulated energy
    acc_subblock_nrg[out] = acc_subblock_nrg[tmp];

    // Update the accumulated energy: maximum of the current and the accumulated energy
    acc_subblock_nrg[tmp] = mpy_32_16_1(acc_subblock_nrg[tmp], fac_acc_subblock_nrg);
    if l_sub(new_window_nrg_f, acc_subblock_nrg[tmp]) > 0 {
        acc_subblock_nrg[tmp] = new_window_nrg_f;
    }
}

/// `CalculateSubblockEnergies`: the energies of the subblocks the new samples complete (the
/// samples left over from the previous frame come from the delay buffer), their accumulated
/// energies and the temporal energy change.
fn calculate_subblock_energies(
    input: &[i16],
    n_samples_available: i16,
    delay_buffer: &DelayBuffer,
    subblock_energies: &mut SubblockEnergies,
) {
    let fac_acc_subblock_nrg = subblock_energies.fac_acc_subblock_nrg;
    let n_subblock_size = delay_buffer.n_subblock_size;
    let n_delay = subblock_energies.n_delay as usize;
    let n_partial_delay = subblock_energies.n_partial_delay;
    let delay_buffer_at = sub(delay_buffer.n_delay, n_partial_delay) as usize;

    // nWindows = (nSamplesAvailable + nPartialDelay) / nSubblockSize
    let n_windows = shr(
        div_s(
            add(n_samples_available, n_partial_delay),
            shl(n_subblock_size, 7),
        ),
        8,
    );

    let acc_tmp = n_delay + n_windows as usize;

    if n_windows > 0 {
        // Process left over samples from the previous frame.
        let mut accu = l_add(1, 0); // MIN_BLOCK_ENERGY
        for k in 0..n_partial_delay as usize {
            let tmp = shr(delay_buffer.buffer[delay_buffer_at + k], SUBBLOCK_NRG_E / 2);
            accu = l_mac0(accu, tmp, tmp);
        }

        // Process new samples in the 0. subblock.
        let w = sub(n_subblock_size, n_partial_delay);
        let mut k: i16 = 0;
        while k < w {
            let tmp = shr(input[k as usize], SUBBLOCK_NRG_E / 2);
            accu = l_mac0(accu, tmp, tmp);
            k += 1;
        }
        subblock_energies.subblock_nrg[n_delay] = accu;

        // Set accumulated subblock energy at this point.
        updated_and_store_acc_window_nrg(
            subblock_energies.subblock_nrg[n_delay],
            &mut subblock_energies.acc_subblock_nrg,
            acc_tmp,
            fac_acc_subblock_nrg,
            n_delay,
        );

        for w in 1..n_windows as usize {
            accu = l_add(1, 0);

            // Process new samples in the w. subblock.
            let k2 = add(k, n_subblock_size);
            while k < k2 {
                let tmp = shr(input[k as usize], SUBBLOCK_NRG_E / 2);
                accu = l_mac0(accu, tmp, tmp);
                k += 1;
            }
            subblock_energies.subblock_nrg[n_delay + w] = accu;

            // Set accumulated subblock energy at this point.
            updated_and_store_acc_window_nrg(
                subblock_energies.subblock_nrg[n_delay + w],
                &mut subblock_energies.acc_subblock_nrg,
                acc_tmp,
                fac_acc_subblock_nrg,
                n_delay + w,
            );
        }

        // Calculate energy change for each block.
        for w in 0..n_windows as usize {
            let w0 = l_add(subblock_energies.subblock_nrg[n_delay + w], 0);
            let w1 = l_add(subblock_energies.subblock_nrg[n_delay + w - 1], 0);
            let mut k: i16 = 0;
            let k2 = if l_sub(w0, w1) > 0 {
                basop_util_divide3232_uu_1616_scale(w0, w1, &mut k)
            } else {
                basop_util_divide3232_uu_1616_scale(w1, w0, &mut k)
            };

            subblock_energies.subblock_nrg_change[n_delay + w] = i16::MAX;
            if sub(k, SUBBLOCK_NRG_CHANGE_E) < 0 {
                subblock_energies.subblock_nrg_change[n_delay + w] =
                    shr(k2, sub(SUBBLOCK_NRG_CHANGE_E, k));
            }
        }
    }
    // the reference copies firState1/2 into locals and back: unchanged
}

/// `UpdateSubblockEnergies`: shift the old subblock energies and calculate those of the new
/// samples.
fn update_subblock_energies(
    input: &[i16],
    n_samples_available: i16,
    delay_buffer: &DelayBuffer,
    subblock_energies: &mut SubblockEnergies,
) {
    // Shift old subblock energies
    for i in 0..subblock_energies.n_delay as usize {
        subblock_energies.subblock_nrg[i] = subblock_energies.subblock_nrg[i + NSUBBLOCKS as usize];
        subblock_energies.acc_subblock_nrg[i] =
            subblock_energies.acc_subblock_nrg[i + NSUBBLOCKS as usize];
        subblock_energies.subblock_nrg_change[i] =
            subblock_energies.subblock_nrg_change[i + NSUBBLOCKS as usize];
    }

    // Compute filtered subblock energies for the new samples
    calculate_subblock_energies(input, n_samples_available, delay_buffer, subblock_energies);
}

/// `RunTransientDetection`: high-pass filter `n_samples_available` samples of `input`, update the
/// subblock energies, run the detector and update the delay buffer.
pub fn run_transient_detection(
    input: &[i16],
    n_samples_available: i16,
    transient_detection: &mut TransientDetection,
) {
    let mut filtered_input = [0i16; L_FRAME48K as usize];

    let subblock_energies = &mut transient_detection.subblock_energies;
    high_pass_filter(
        input,
        n_samples_available,
        &mut subblock_energies.fir_state1,
        &mut subblock_energies.fir_state2,
        &mut filtered_input,
    );

    // Update subblock energies.
    update_subblock_energies(
        &filtered_input,
        n_samples_available,
        &transient_detection.delay_buffer,
        &mut transient_detection.subblock_energies,
    );

    // Run transient detectors.
    run_transient_detector(transient_detection);

    // Update the delay buffer.
    update_delay_buffer(
        &filtered_input,
        n_samples_available,
        &mut transient_detection.delay_buffer,
    );
}

/// `SetTCXModeInfo`: choose the TCX mode (`TCX_10`, `TCX_20` or `NO_TCX`) of a MODE2 frame and the
/// window overlaps, from the transient detector of `st` (the reference is handed
/// `&st->transientDetection` and writes `&st->tcx_cfg.tcx_curr_overlap_mode`, so both are the
/// state's own fields here).
pub fn set_tcx_mode_info(st: &mut EncoderState) {
    if sub(st.codec_mode, MODE2) != 0 {
        return;
    }
    let transient_detector = &st.transient_detection.transient_detector;

    // determine window sequence (1 long or 2 short windows)
    if st.tcx10_enabled != 0 && st.tcx20_enabled != 0 {
        // window switching based on transient detector output
        if (transient_detector.b_is_attack_present != 0
            || l_sub(
                mpy_32_16_1(st.curr_energy_hf, 840 /* 1/39 Q15 */),
                st.prev_energy_hf,
            ) > 0)
            && sub(st.last_core, ACELP_CORE) != 0
            && sub(st.last_core, AMR_WB_CORE) != 0
        {
            st.tcx_mode = TCX_10;
        } else {
            st.tcx_mode = TCX_20;
        }
    } else if st.tcx10_enabled != 0 {
        // window selection (non-adaptive) based on flags only
        st.tcx_mode = TCX_10;
    } else if st.tcx20_enabled != 0 {
        st.tcx_mode = TCX_20;
    } else {
        st.tcx_mode = NO_TCX;
    }

    if st.last_core == ACELP_CORE || st.last_core == AMR_WB_CORE {
        st.tcx_cfg.tcx_last_overlap_mode = TRANSITION_OVERLAP;
    } else if sub(st.tcx_mode, TCX_10) == 0
        && sub(st.tcx_cfg.tcx_curr_overlap_mode, ALDO_WINDOW) == 0
    {
        st.tcx_cfg.tcx_last_overlap_mode = FULL_OVERLAP;
    } else {
        st.tcx_cfg.tcx_last_overlap_mode = st.tcx_cfg.tcx_curr_overlap_mode;
    }

    // determine window overlaps (0 full, 2 none, or 3 half)
    let attack_index = transient_detector.attack_index;
    let mut tcx_mode_overlap: i16;
    if sub(st.tcx_mode, TCX_10) == 0 {
        if attack_index < 0 {
            tcx_mode_overlap = HALF_OVERLAP;
        } else {
            tcx_mode_overlap = attack_index & 3;
            if sub(tcx_mode_overlap, 1) == 0 {
                tcx_mode_overlap = FULL_OVERLAP;
            }
        }
    } else if sub(st.tcx_mode, TCX_20) == 0 {
        if sub(attack_index, 7) == 0 {
            tcx_mode_overlap = HALF_OVERLAP;
        } else if sub(attack_index, 6) == 0 {
            tcx_mode_overlap = MIN_OVERLAP;
        } else {
            tcx_mode_overlap = ALDO_WINDOW;
        }
    } else {
        // NO_TCX
        tcx_mode_overlap = TRANSITION_OVERLAP;
    }

    if sub(st.tcx_cfg.tcx_last_overlap_mode, TRANSITION_OVERLAP) == 0
        && sub(tcx_mode_overlap, ALDO_WINDOW) == 0
    {
        tcx_mode_overlap = FULL_OVERLAP;
    }

    // the reference asserts here that the overlap is not 1
    st.tcx_cfg.tcx_curr_overlap_mode = tcx_mode_overlap;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_20_ms_frame_at_16_khz_has_eight_subblocks_of_40_samples() {
        let mut detection = TransientDetection::zeroed();
        init_transient_detection(320, 64, &mut detection);
        assert_eq!(detection.delay_buffer.n_subblock_size, 40);
        // 64 samples of delay = one subblock plus 24 samples
        assert_eq!(detection.subblock_energies.n_partial_delay, 24);
        assert_eq!(detection.transient_detector.n_delay, 1);
        assert_eq!(detection.delay_buffer.n_delay, 24);
        // the detector's own delay (1) wins over the history's (1), then NSUBBLOCKS + 1 are added
        assert_eq!(detection.subblock_energies.n_delay, 1 + NSUBBLOCKS + 1);
        assert!(detection.subblock_energies.p_delay_buffer);
        assert!(detection.transient_detector.p_subblock_energies);
        assert_eq!(
            detection.transient_detector.check_subblocks_for_attack,
            CheckSubblocksForAttack::GetAttackForTcxDecision
        );
        assert_eq!(detection.transient_detector.attack_index, -1);
        assert!(detection
            .subblock_energies
            .subblock_nrg
            .iter()
            .all(|&v| v == 1));
        assert!(detection
            .subblock_energies
            .subblock_nrg_change
            .iter()
            .all(|&v| v == 0x7fff));
    }

    fn detection() -> TransientDetection {
        let mut detection = TransientDetection::zeroed();
        init_transient_detection(320, 64, &mut detection);
        detection
    }

    #[test]
    fn a_silent_frame_has_no_attack_and_a_steady_energy_change() {
        let mut detection = detection();
        for _ in 0..3 {
            run_transient_detection(&[0i16; 320], 320, &mut detection);
        }
        assert_eq!(detection.transient_detector.b_is_attack_present, 0);
        let flatness = get_tcx_avg_temporal_flatness_measure(&detection, 8, 0);
        run_transient_detection(&[0i16; 320], 320, &mut detection);
        assert_eq!(
            get_tcx_avg_temporal_flatness_measure(&detection, 8, 0),
            flatness
        );
    }

    #[test]
    fn a_click_after_silence_is_an_attack_and_raises_the_energy_change() {
        let mut detection = detection();
        for _ in 0..3 {
            run_transient_detection(&[0i16; 320], 320, &mut detection);
        }
        let quiet = get_tcx_avg_temporal_flatness_measure(&detection, 8, 0);
        let mut frame = [0i16; 320];
        frame[200] = 20000;
        frame[201] = -20000;
        let mut attack_seen = false;
        let mut loudest = 0;
        // the detector is delayed by the MDCT delay: the click shows within the next frames
        for input in [frame, [0i16; 320], [0i16; 320]] {
            run_transient_detection(&input, 320, &mut detection);
            attack_seen |= detection.transient_detector.b_is_attack_present == 1;
            loudest = loudest.max(get_tcx_maxenergy_change(&detection, 0, 8, 0));
        }
        assert!(attack_seen);
        assert!(loudest > quiet);
    }

    #[test]
    fn the_high_pass_filter_passes_nothing_of_a_constant_after_the_start() {
        let input = [500i16; 16];
        let (mut state1, mut state2) = (500, 500);
        let mut output = [0i16; 16];
        high_pass_filter(&input, 16, &mut state1, &mut state2, &mut output);
        // 0.375 - 0.5 + 0.125 = 0 of a constant
        assert!(output.iter().all(|&v| v == 0));
        assert_eq!((state1, state2), (500, 500));
    }

    #[test]
    fn a_plain_mode2_frame_with_only_tcx20_enabled_selects_tcx20() {
        let mut st = Box::new(EncoderState::zeroed());
        st.codec_mode = MODE2;
        st.tcx20_enabled = 1;
        st.last_core = crate::evs::cnst::TCX_20_CORE;
        st.transient_detection.transient_detector.attack_index = 3;
        set_tcx_mode_info(&mut st);
        assert_eq!(st.tcx_mode, TCX_20);
        assert_eq!(st.tcx_cfg.tcx_curr_overlap_mode, ALDO_WINDOW);
        // not MODE2: untouched
        st.codec_mode = 1;
        st.tcx_mode = -5;
        set_tcx_mode_info(&mut st);
        assert_eq!(st.tcx_mode, -5);
    }
}
