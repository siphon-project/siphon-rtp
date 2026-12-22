//! The background filter of the two-path MDF (see [`super::MdfFilter`]): a second set of partition
//! weights that adapts on every far-end-active block whatever the double-talk detector says, and the
//! rules that copy it over the protected foreground when it is clearly better, or reset it to the
//! foreground when it has diverged. This is the foreground/background scheme of J.-M. Valin, "On
//! adjusting the learning rate in frequency domain echo cancellation with double-talk", IEEE TASLP
//! 15(3), 2007, and the same rules the time-domain two-path backend applies (a background that is
//! confidently echo-only and has the lower residual is copied, one at
//! [`super::DIVERGE_RESIDUAL_MARGIN`] times the foreground's is reset, the `NCC_*` thresholds), over
//! smoothed block energies instead of one frame's. The one difference is the copy margin and run, see
//! [`MDF_BACKGROUND_COPY_MARGIN`].
//!
//! A third rule, a restart from zero, keeps a background that is worse than no filter from lingering:
//! see [`MDF_BACKGROUND_LOUDER_BLOCKS`].
//!
//! Known limit: the copy needs a background that reads as echo-only (`ρ ≥` [`NCC_COPY_THRESHOLD`])
//! and beats the foreground by [`MDF_BACKGROUND_COPY_MARGIN`] often enough to net
//! [`MDF_BACKGROUND_COPY_BLOCKS`] blocks, each block that does not qualify taking one off: 62 blocks
//! when three in four qualify, never when only half do. On a line whose noise floor caps the cancellation at under
//! about 10 dB the correlation is under the threshold on a good share of the quiet blocks, so a
//! foreground that was wrecked on such a line is repaired late, and often only partly. The run is
//! not relaxed further: it is what keeps a gated or creeping echo from being copied over a foreground
//! that was better over the call.

use super::{MdfFilter, DIVERGE_RESIDUAL_MARGIN, MDF_NCC_ENERGY_FLOOR, NCC_COPY_THRESHOLD};
use crate::fft::Complex;

/// Smoothing factor for the per-block energies the MDF compares between its foreground and background
/// filters (`s ← β·s + (1−β)·x`, so a window of about five blocks, ~80 ms): one block of a modulated
/// far end is too noisy to rank two filters.
pub(super) const MDF_BACKGROUND_SMOOTHING: f64 = 0.8;
/// Blocks of run the background must earn by beating the foreground (residual at most
/// [`MDF_BACKGROUND_COPY_MARGIN`] of it, confidently echo-only) before it is copied over the
/// foreground: 32 blocks, about half a second if every block qualifies (see
/// [`MDF_BACKGROUND_COPY_MISS_PENALTY`]). An echo that is gated, or a path that creeps, makes
/// the background the better filter for a few blocks at a time (a gate switching, a syllable the
/// foreground was frozen through), and copying it then replaced a foreground that was better over
/// the call. A wrecked foreground stays wrecked, so waiting half a second to repair it costs nothing
/// that matters.
pub(super) const MDF_BACKGROUND_COPY_BLOCKS: usize = 32;
/// A block in which the background does not qualify takes this many off the run towards
/// [`MDF_BACKGROUND_COPY_BLOCKS`] instead of ending it, so the run needs a net of that many blocks
/// (62 blocks when three in four qualify) and never completes when only half of them do. On a line whose noise caps the cancellation at under about
/// 10 dB, one quiet syllable drops the correlation under the echo-only threshold, and a run that a
/// single such block ended almost never completed there. A gated or creeping echo, which the run
/// exists for, makes the background the better filter only part of the time, and a penalty of one
/// still keeps that from completing it.
pub(super) const MDF_BACKGROUND_COPY_MISS_PENALTY: usize = 1;
/// A background is copied over the foreground only when its smoothed residual energy is at most this
/// fraction of the foreground's (6 dB better), where the time-domain backend uses
/// [`super::COPY_RESIDUAL_MARGIN`] (0.46 dB) on one frame. A background adapts through everything, so
/// on a path that is not a stationary linear echo (an echo gated by a loudspeaker or a network
/// suppressor, a path creeping a little each second) it is often a little better than the
/// foreground over a few blocks, and copying it on that evidence replaced a foreground that was
/// better over the call (a gated echo ended up at half the cancellation the foreground alone
/// held). A wrecked
/// foreground (a caller it learned, a path that moved) loses to its background by far more than
/// 6 dB, so the stricter margin costs the repair nothing.
pub(super) const MDF_BACKGROUND_COPY_MARGIN: f64 = 0.25;
/// Consecutive blocks the background residual must sit at [`DIVERGE_RESIDUAL_MARGIN`] times the
/// foreground's before the background is reset to the foreground.
pub(super) const MDF_BACKGROUND_RESET_BLOCKS: usize = 4;
/// Consecutive far-end-active blocks the background's smoothed residual may exceed the smoothed
/// microphone energy before the background is restarted from zero (about half a second). A filter
/// that makes the block louder than the microphone is worse than no filter at all. A caller talking
/// over the bootstrap at a low echo gain blows both filters up; the foreground is then held by its
/// double-talk freeze, and without this the background, the only filter that can repair it, bleeds
/// the damage off over tens of seconds. The foreground is never touched by this rule, the restart is
/// not a release of the freeze.
pub(super) const MDF_BACKGROUND_LOUDER_BLOCKS: usize = 32;
/// The second filter of the two-path MDF: it adapts on every far-end-active block, double talk or
/// not, and is copied over the (protected) foreground when it is clearly better. Shares the
/// foreground's spectrum delay line, normalizer and scratch, so it costs one weight array per
/// partition, one block of error and a few scalars.
#[derive(Clone, Debug)]
pub(super) struct MdfBackground {
    /// Background weights, `K·bins` complex (partition-major, as the foreground's).
    pub(super) weights: Vec<Complex>,
    /// The background's residual for the current block (`B` reals), also the error it adapts on.
    pub(super) block_error: Vec<f32>,
    /// Smoothed microphone energy.
    pub(super) mic_sq: f64,
    /// Smoothed foreground residual energy.
    pub(super) foreground_residual_sq: f64,
    /// Smoothed background residual energy.
    pub(super) residual_sq: f64,
    /// Smoothed background echo-estimate energy.
    pub(super) echo_sq: f64,
    /// Smoothed microphone / background-echo-estimate cross energy.
    pub(super) mic_echo: f64,
    /// Run towards a copy: one for each block the copy criterion holds, less
    /// [`MDF_BACKGROUND_COPY_MISS_PENALTY`] for each block it does not.
    pub(super) copy_streak: usize,
    /// Consecutive blocks the divergence criterion has held.
    pub(super) reset_streak: usize,
    /// Consecutive far-end-active blocks the smoothed background residual has exceeded the smoothed
    /// microphone energy, see [`MDF_BACKGROUND_LOUDER_BLOCKS`].
    pub(super) louder_streak: usize,
    /// Zero restarts of the background since construction (observable by tests).
    pub(super) restarts: u64,
    /// The background is bit-identical to the foreground and is not run. From zero weights (a new,
    /// re-aligned or reset filter), and again after a copy or a reset, the foreground adapts on exactly
    /// the blocks the background does, over the same error, until the foreground freezes on a
    /// far-end-active block (the convergence latch set and a double-talk hold up). The second
    /// filter's transforms would only recompute the foreground's, so its energies are taken from the
    /// foreground's and its weights (stale while this holds) are copied from the foreground the block
    /// the two part, see [`MdfFilter::background_step`]. A call that never meets double talk after
    /// the latch pays for one filter.
    pub(super) shadowing: bool,
    /// Test hook: keep the background running as a filter of its own, to compare it with the shadow.
    #[cfg(test)]
    pub(super) never_shadow: bool,
    /// Background to foreground copies since construction (observable by tests).
    pub(super) copies: u64,
    /// Foreground to background resets since construction (observable by tests).
    pub(super) resets: u64,
}

impl MdfBackground {
    pub(super) fn new(weight_len: usize, block_size: usize) -> Self {
        Self {
            weights: vec![Complex::default(); weight_len],
            block_error: vec![0.0; block_size],
            mic_sq: 0.0,
            foreground_residual_sq: 0.0,
            residual_sq: 0.0,
            echo_sq: 0.0,
            mic_echo: 0.0,
            copy_streak: 0,
            reset_streak: 0,
            louder_streak: 0,
            restarts: 0,
            shadowing: true,
            #[cfg(test)]
            never_shadow: false,
            copies: 0,
            resets: 0,
        }
    }

    /// Forget the weights and every comparison (the filter was re-aligned or reset).
    pub(super) fn clear(&mut self) {
        self.weights
            .iter_mut()
            .for_each(|w| *w = Complex::default());
        self.mic_sq = 0.0;
        self.foreground_residual_sq = 0.0;
        self.residual_sq = 0.0;
        self.echo_sq = 0.0;
        self.mic_echo = 0.0;
        self.copy_streak = 0;
        self.reset_streak = 0;
        self.louder_streak = 0;
        self.copies = 0;
        self.resets = 0;
        self.restarts = 0;
        // The foreground is zeroed with it (re-aligned or reset), so they are identical again.
        self.rejoin();
    }

    /// The background and the foreground are the same filter again: run it as a shadow until the
    /// foreground next freezes.
    fn rejoin(&mut self) {
        #[cfg(test)]
        if self.never_shadow {
            return;
        }
        self.shadowing = true;
    }

    /// Restart from an empty filter: zero weights and every statistic the copy rule reads, so the
    /// background cannot be copied until it has earned the correlation and the margin again.
    fn restart(&mut self) {
        self.weights
            .iter_mut()
            .for_each(|w| *w = Complex::default());
        self.echo_sq = 0.0;
        self.mic_echo = 0.0;
        // An empty filter removes nothing: its residual is the microphone.
        self.residual_sq = self.mic_sq;
        self.copy_streak = 0;
        self.reset_streak = 0;
        self.louder_streak = 0;
        self.restarts += 1;
        // Zero is no longer the foreground.
        self.shadowing = false;
    }

    /// Count one block towards the restart (see [`MDF_BACKGROUND_LOUDER_BLOCKS`]) and say whether the
    /// run is complete. The run is of consecutive far-end-active blocks in which the smoothed
    /// residual exceeds the smoothed microphone energy: a block in which it does not ends the run,
    /// and a block without far-end excitation is not a block of it and neither counts nor ends it.
    pub(super) fn track_louder(&mut self, far_active: bool) -> bool {
        if !far_active {
            return false;
        }
        if self.mic_sq > MDF_NCC_ENERGY_FLOOR && self.residual_sq > self.mic_sq {
            self.louder_streak += 1;
        } else {
            self.louder_streak = 0;
        }
        self.louder_streak >= MDF_BACKGROUND_LOUDER_BLOCKS
    }

    /// Normalized cross-correlation of the microphone and the background's echo estimate over the
    /// smoothed window, `None` while either is below [`MDF_NCC_ENERGY_FLOOR`].
    pub(super) fn correlation(&self) -> Option<f32> {
        (self.mic_sq > MDF_NCC_ENERGY_FLOOR && self.echo_sq > MDF_NCC_ENERGY_FLOOR)
            .then(|| (self.mic_echo / (self.mic_sq * self.echo_sq).sqrt()) as f32)
    }
}

/// The foreground's energies over one block, from which the background's are taken while it is a
/// shadow of it and against which it is ranked.
#[derive(Clone, Copy, Debug)]
pub(super) struct BlockSums {
    pub(super) mic_sq: f64,
    pub(super) echo_sq: f64,
    pub(super) mic_echo: f64,
    pub(super) residual_sq: f64,
}

/// What the foreground/background comparison decided for a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BackgroundDecision {
    Keep,
    /// Copy the background over the foreground.
    Copy,
    /// Reset the background to the foreground.
    Reset,
}

impl MdfFilter {
    /// The two-filter step (the foreground/background scheme of the module header, with the
    /// time-domain backend's copy / [`DIVERGE_RESIDUAL_MARGIN`] rules): run the background on the
    /// block, adapt it on every far-end-active block (no double-talk freeze), then compare smoothed
    /// residuals.
    ///
    /// - **Copy** background to foreground once the run of [`MDF_BACKGROUND_COPY_BLOCKS`] blocks in
    ///   which the background is confidently echo-only (`ρ ≥` [`NCC_COPY_THRESHOLD`]) and its residual
    ///   is at most [`MDF_BACKGROUND_COPY_MARGIN`] of the foreground's. The foreground's double-talk hold
    ///   is cleared (it was held by the filter that was just replaced) and its smoothed residual is
    ///   taken from the background, so the next block is ranked against the filter now in place.
    /// - **Reset** the background to the foreground after [`MDF_BACKGROUND_RESET_BLOCKS`] consecutive
    ///   blocks at [`DIVERGE_RESIDUAL_MARGIN`] times the foreground's residual, so a talker the
    ///   background learned does not linger.
    /// - **Restart** the background from zero after [`MDF_BACKGROUND_LOUDER_BLOCKS`] far-end-active
    ///   blocks in which its residual exceeds the microphone energy. The foreground is not touched.
    ///
    /// No-op without a background (the Geigel mode).
    pub(super) fn background_step(
        &mut self,
        foreground: BlockSums,
        far_active: bool,
        foreground_adapted: bool,
    ) {
        let Some(mut background) = self.background.take() else {
            return;
        };
        if background.shadowing && far_active && !foreground_adapted {
            // The foreground froze on a block the background adapts on: they part here. The
            // foreground has not moved this block, so its weights are what the background would have
            // started the block from.
            background.weights.copy_from_slice(&self.weights);
            background.shadowing = false;
        }
        let block = self.block_size;
        let fft_size = self.fft_size;
        let bins = self.bins;

        // Nothing is ranked or adapted on a block without far-end excitation, so the filter is not run.
        let (sum_echo_sq, sum_mic_echo, sum_residual_sq) = if background.shadowing || !far_active {
            (
                foreground.echo_sq,
                foreground.mic_echo,
                foreground.residual_sq,
            )
        } else {
            // Y_bg = Σ_k Wbg_k ⊙ X_{m-k}; the foreground is done with the output scratch.
            for slot in self.y_spectrum.iter_mut() {
                *slot = Complex::default();
            }
            for k in 0..self.partitions {
                let weight_base = k * bins;
                let x_base = self.partition_slot(k) * bins;
                for bin in 0..bins {
                    let w = background.weights[weight_base + bin];
                    let x = self.x_spectra[x_base + bin];
                    self.y_spectrum[bin].re += w.re * x.re - w.im * x.im;
                    self.y_spectrum[bin].im += w.re * x.im + w.im * x.re;
                }
            }
            self.fft.inverse(&self.y_spectrum, &mut self.y_time);
            let mut sum_echo_sq = 0.0f64;
            let mut sum_mic_echo = 0.0f64;
            let mut sum_residual_sq = 0.0f64;
            for i in 0..block {
                let mic = self.in_near[i];
                let echo = self.y_time[block + i];
                let residual = mic - echo;
                background.block_error[i] = residual;
                let (mic64, echo64, residual64) =
                    (f64::from(mic), f64::from(echo), f64::from(residual));
                sum_echo_sq += echo64 * echo64;
                sum_mic_echo += mic64 * echo64;
                sum_residual_sq += residual64 * residual64;
            }
            (sum_echo_sq, sum_mic_echo, sum_residual_sq)
        };

        if far_active {
            if !background.shadowing {
                self.frame_time[..block].iter_mut().for_each(|s| *s = 0.0);
                self.frame_time[block..fft_size].copy_from_slice(&background.block_error);
                self.adapt_weights(&mut background.weights);
            }

            let keep = MDF_BACKGROUND_SMOOTHING;
            let take = 1.0 - keep;
            background.mic_sq = keep * background.mic_sq + take * foreground.mic_sq;
            background.foreground_residual_sq =
                keep * background.foreground_residual_sq + take * foreground.residual_sq;
            background.residual_sq = keep * background.residual_sq + take * sum_residual_sq;
            background.echo_sq = keep * background.echo_sq + take * sum_echo_sq;
            background.mic_echo = keep * background.mic_echo + take * sum_mic_echo;
        }
        if background.track_louder(far_active) {
            background.restart();
        }

        let decision = Self::background_decision(far_active, &mut background);
        match decision {
            BackgroundDecision::Keep => {}
            BackgroundDecision::Copy => {
                if !background.shadowing {
                    self.weights.copy_from_slice(&background.weights);
                }
                // The two are the same filter again, until the foreground next freezes.
                background.rejoin();
                background.copies += 1;
                background.foreground_residual_sq = background.residual_sq;
                self.dt_hold_blocks = 0;
            }
            BackgroundDecision::Reset => {
                if !background.shadowing {
                    background.weights.copy_from_slice(&self.weights);
                }
                // The two are the same filter again, until the foreground next freezes.
                background.rejoin();
                background.resets += 1;
                background.residual_sq = background.foreground_residual_sq;
            }
        }
        self.background = Some(background);
    }

    /// Update the copy / reset streaks from the smoothed energies and say what to do this block.
    pub(super) fn background_decision(
        far_active: bool,
        background: &mut MdfBackground,
    ) -> BackgroundDecision {
        if !far_active || background.mic_sq <= MDF_NCC_ENERGY_FLOOR {
            // Nothing to rank the filters on: the streaks wait for the next excited block.
            return BackgroundDecision::Keep;
        }
        let echo_only = background
            .correlation()
            .is_some_and(|rho| rho >= NCC_COPY_THRESHOLD);
        let better = echo_only
            && background.residual_sq
                <= MDF_BACKGROUND_COPY_MARGIN * background.foreground_residual_sq;
        let diverged = background.residual_sq > MDF_NCC_ENERGY_FLOOR
            && background.residual_sq
                >= DIVERGE_RESIDUAL_MARGIN * background.foreground_residual_sq;
        background.copy_streak = if better {
            background.copy_streak + 1
        } else {
            background
                .copy_streak
                .saturating_sub(MDF_BACKGROUND_COPY_MISS_PENALTY)
        };
        background.reset_streak = if diverged {
            background.reset_streak + 1
        } else {
            0
        };
        if background.copy_streak >= MDF_BACKGROUND_COPY_BLOCKS {
            background.copy_streak = 0;
            BackgroundDecision::Copy
        } else if background.reset_streak >= MDF_BACKGROUND_RESET_BLOCKS {
            background.reset_streak = 0;
            BackgroundDecision::Reset
        } else {
            BackgroundDecision::Keep
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The decision rules on their own, with the numbers written out so that a changed constant fails
    /// here: a copy needs a run of 32 blocks, a background at most a quarter of the foreground's
    /// residual and a correlation of at least 0.90; a block that does not qualify takes one off the
    /// run; a reset needs 4 consecutive diverged blocks at twice the foreground's residual; a block
    /// without far-end excitation ranks nothing.
    #[test]
    fn the_background_decision_follows_the_copy_and_reset_rules() {
        let background_with = |mic: f64, foreground: f64, residual: f64, echo: f64| {
            let mut background = MdfBackground::new(1, 1);
            background.mic_sq = mic;
            background.foreground_residual_sq = foreground;
            background.residual_sq = residual;
            background.echo_sq = echo;
            // A perfectly correlated echo estimate: rho = mic_echo / sqrt(mic * echo) = 1.
            background.mic_echo = (mic * echo).sqrt();
            background
        };
        let decide =
            |background: &mut MdfBackground| MdfFilter::background_decision(true, background);
        // A qualifying background (20 dB removed, rho 1, against a foreground at 3 dB): copied on the
        // 32nd block and not before.
        let mut strong = background_with(1.0, 0.5, 0.01, 1.0);
        for block in 1..32 {
            assert_eq!(
                decide(&mut strong),
                BackgroundDecision::Keep,
                "block {block}"
            );
        }
        assert_eq!(decide(&mut strong), BackgroundDecision::Copy);
        // The run starts over after a copy.
        assert_eq!(decide(&mut strong), BackgroundDecision::Keep);
        // Better than the foreground by more than the margin (a fifth) but removing only 7 dB:
        // copied too, whatever the absolute depth.
        let mut modest = background_with(1.0, 0.9, 0.18, 1.0);
        let copied_at = (1..=64).find(|_| decide(&mut modest) == BackgroundDecision::Copy);
        assert_eq!(copied_at, Some(32));
        // Better, but not by the margin: 0.3 of the foreground against a quarter. Never copied.
        let mut level = background_with(1.0, 0.5, 0.15, 1.0);
        for _ in 0..200 {
            assert_eq!(decide(&mut level), BackgroundDecision::Keep);
        }
        // Not echo-only (rho 0.2, well under 0.90): never copied however good the residual.
        let mut uncorrelated = background_with(1.0, 0.5, 0.01, 1.0);
        uncorrelated.mic_echo = 0.2;
        for _ in 0..200 {
            assert_eq!(decide(&mut uncorrelated), BackgroundDecision::Keep);
        }
        // A background that qualifies on three blocks in four still earns its copy, after 62
        // blocks (net two a round of four); one that qualifies on every other block never does.
        let qualifying = background_with(1.0, 0.5, 0.01, 1.0);
        let missing = |background: &MdfBackground| {
            let mut missing = background.clone();
            missing.mic_echo = 0.2;
            missing
        };
        let mut mostly = qualifying.clone();
        let mut copied_at = None;
        for block in 1..=200 {
            let mut next = if block % 4 == 0 {
                missing(&qualifying)
            } else {
                qualifying.clone()
            };
            next.copy_streak = mostly.copy_streak;
            mostly = next;
            if decide(&mut mostly) == BackgroundDecision::Copy {
                copied_at = Some(block);
                break;
            }
        }
        assert_eq!(copied_at, Some(62));
        let mut half = qualifying.clone();
        for block in 1..=400 {
            let mut next = if block % 2 == 0 {
                missing(&qualifying)
            } else {
                qualifying.clone()
            };
            next.copy_streak = half.copy_streak;
            half = next;
            assert_eq!(decide(&mut half), BackgroundDecision::Keep, "block {block}");
        }
        // Diverged: three times the foreground's residual, for the reset run of 4.
        let mut diverged = background_with(1.0, 0.1, 0.3, 1.0);
        diverged.mic_echo = 0.0;
        for block in 1..4 {
            assert_eq!(
                decide(&mut diverged),
                BackgroundDecision::Keep,
                "block {block}"
            );
        }
        assert_eq!(decide(&mut diverged), BackgroundDecision::Reset);
        // Just under twice the foreground's residual is not diverged.
        let mut close = background_with(1.0, 0.1, 0.19, 1.0);
        close.mic_echo = 0.0;
        for _ in 0..100 {
            assert_eq!(decide(&mut close), BackgroundDecision::Keep);
        }
        // A block without far-end excitation ranks nothing and breaks no run.
        let mut idle = background_with(1.0, 0.1, 0.3, 1.0);
        idle.mic_echo = 0.0;
        for _ in 0..16 {
            assert_eq!(
                MdfFilter::background_decision(false, &mut idle),
                BackgroundDecision::Keep
            );
        }
        assert_eq!((idle.copy_streak, idle.reset_streak), (0, 0));
    }

    /// The restart run is 32 consecutive far-end-active blocks in which the background is louder than
    /// the microphone: one block that is not louder ends it, and a block without far-end excitation
    /// neither counts towards it nor ends it.
    #[test]
    fn the_restart_run_is_consecutive_and_counts_far_end_active_blocks_only() {
        let mut louder = MdfBackground::new(1, 1);
        louder.mic_sq = 1.0;
        louder.residual_sq = 2.0;
        let mut quieter = louder.clone();
        quieter.residual_sq = 0.5;
        // Louder on every block: complete on the 32nd, not before.
        for block in 1..MDF_BACKGROUND_LOUDER_BLOCKS {
            assert!(!louder.track_louder(true), "block {block}");
        }
        assert!(louder.track_louder(true));
        // One block that is not louder starts the run over, however long it had been.
        let mut broken = louder.clone();
        broken.louder_streak = 0;
        for _ in 0..MDF_BACKGROUND_LOUDER_BLOCKS - 1 {
            assert!(!broken.track_louder(true));
        }
        broken.residual_sq = quieter.residual_sq;
        assert!(!broken.track_louder(true));
        assert_eq!(broken.louder_streak, 0);
        broken.residual_sq = louder.residual_sq;
        for block in 1..MDF_BACKGROUND_LOUDER_BLOCKS {
            assert!(!broken.track_louder(true), "block {block} after the break");
        }
        assert!(broken.track_louder(true));
        // Blocks without far-end excitation are not counted (a long idle stretch never completes the
        // run) and do not end a run in progress.
        let mut idle = louder.clone();
        idle.louder_streak = 0;
        for _ in 0..200 {
            assert!(!idle.track_louder(false));
        }
        assert_eq!(idle.louder_streak, 0);
        for _ in 0..MDF_BACKGROUND_LOUDER_BLOCKS - 1 {
            assert!(!idle.track_louder(true));
            assert!(!idle.track_louder(false));
        }
        assert_eq!(idle.louder_streak, MDF_BACKGROUND_LOUDER_BLOCKS - 1);
        assert!(idle.track_louder(true));
        // Nothing to compare against while the microphone is under the energy floor.
        let mut silent = louder.clone();
        silent.mic_sq = MDF_NCC_ENERGY_FLOOR / 2.0;
        silent.residual_sq = 1.0;
        for _ in 0..200 {
            assert!(!silent.track_louder(true));
        }
    }

    /// A restart leaves an empty filter that is ranked as one: zero weights, the residual of a filter
    /// that removes nothing (the microphone), no correlation to be copied on, no runs, and a count.
    #[test]
    fn a_restart_leaves_an_empty_filter_that_cannot_be_copied_yet() {
        let mut background = MdfBackground::new(4, 2);
        background
            .weights
            .iter_mut()
            .for_each(|w| *w = Complex::new(1.0, -2.0));
        background.mic_sq = 3.0;
        background.residual_sq = 9.0;
        background.echo_sq = 5.0;
        background.mic_echo = 4.0;
        background.copy_streak = 20;
        background.reset_streak = 2;
        background.louder_streak = MDF_BACKGROUND_LOUDER_BLOCKS;
        background.shadowing = true;
        background.restart();
        assert!(background
            .weights
            .iter()
            .all(|w| w.re == 0.0 && w.im == 0.0));
        assert_eq!(background.residual_sq, 3.0);
        assert_eq!((background.echo_sq, background.mic_echo), (0.0, 0.0));
        assert_eq!(background.correlation(), None);
        assert_eq!(
            (
                background.copy_streak,
                background.reset_streak,
                background.louder_streak
            ),
            (0, 0, 0)
        );
        assert_eq!(background.restarts, 1);
        assert!(!background.shadowing, "zero is no longer the foreground");
    }
}
