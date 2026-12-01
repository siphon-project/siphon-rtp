//! TS 26.442 `lib_enc/transient_detection.c`: the TCX transient detector (initialisation).
//!
//! The reference's `TransientDetector` and `SubblockEnergies` hold pointers to their siblings in
//! `TransientDetection`; the Rust state keeps those as flags (see the generated
//! `TransientDetector::p_subblock_energies`) and the init functions are handed the sibling a
//! pointer would have led them to.

use crate::evs::cnst::NSUBBLOCKS;
use crate::evs::enc::state::{
    DelayBuffer, SubblockEnergies, TransientDetection, TransientDetector,
};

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
}
