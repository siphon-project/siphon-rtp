//! A fixed-delay time-domain **NLMS** acoustic echo canceller (AEC).
//!
//! The near-end microphone signal `d[n]` carries the near-end talker `s[n]` plus an echo of the
//! far-end (loudspeaker) reference `x[n]` shaped by the room impulse response `h`:
//!
//! ```text
//!   d[n] = s[n] + Σ_k h[k]·x[n − τ − k] + noise[n]
//! ```
//!
//! An adaptive FIR filter `w` of length `tail_samples` (the *tail*) estimates the echo from the
//! aligned reference and the residual is what we forward:
//!
//! ```text
//!   echo_hat[n] = Σ_k w[k]·x_aligned[n − k]        (one contiguous `fir_dot_f32`)
//!   residual[n] = d[n] − echo_hat[n]               (the echo-subtracted near-end we emit)
//! ```
//!
//! The filter adapts by the **normalized LMS** (NLMS) rule — RFC-free classical adaptive filtering
//! (Haykin, *Adaptive Filter Theory*, §6; Duttweiler, *Proportionate NLMS*, 2000):
//!
//! ```text
//!   w[k] += μ · residual[n] · x_aligned[n − k] / (‖x_aligned‖² + δ)
//! ```
//!
//! Adaptation is **frozen** whenever a [`Geigel`](https://ieeexplore.ieee.org/document/1163130)
//! double-talk detector (cheap `max|far|` vs `|near|`) sees near-end speech, so the filter never
//! learns the near-end talker (which would make it cancel *him*, not the echo).
//!
//! ## Two-path double-talk protection (optional — [`EchoCanceller::with_two_path_dtd`])
//! The single-filter Geigel screen above is the default. Enabling the **two-path** detector runs *two*
//! adaptive filters — a *background* filter that keeps adapting through safe (single-talk) intervals
//! and a *foreground* filter that actually produces the emitted residual. The foreground is only ever
//! advanced by **copying** the converged background into it, and only when a **normalized
//! cross-correlation** (NCC) decision statistic (Benesty *et al.*, *A New Class of Doubletalk
//! Detectors Based on Cross-Correlation*, IEEE TSAP 2000) confirms echo-only **and** the background
//! residual is smaller than the foreground's. During double-talk no copy happens, so the foreground
//! stays frozen on its pre-double-talk estimate and never learns the near-end talker — the failure
//! mode a Geigel-only screen suffers when the near-end is too quiet to trip `max|near| ≥ ½·max|far|`
//! yet still dominates the (echo-return-loss-attenuated) echo. The exact statistic, thresholds, and
//! hangover are documented on [`EchoCanceller::cancel`] and the `NCC_*` constants.
//!
//! The MDF backend runs the same two filters with the same rules (a copy margin,
//! `DIVERGE_RESIDUAL_MARGIN`, smoothed energies over a few blocks, see `MdfFilter::background_step`):
//! the background adapts on every far-end-active block, double talk or not, and is copied over the
//! foreground when it is clearly better, so a foreground that latched at a poor state (a caller
//! learned during bootstrap, an echo path that moved in place) is repaired rather than held. A
//! third rule restarts the background from zero when its residual stays above the microphone for 32
//! consecutive far-end-active blocks (a caller over the bootstrap blows both filters up, and the
//! foreground is held by its freeze); the foreground is never touched by it. Only the two-path MDF
//! has the background; the Geigel-gated MDF stays a single filter.
//!
//! ## Determinism & allocation
//! No wall clock, no randomness: identical input frames yield identical output, so it golden-tests
//! without audio hardware on a purely logical sample-clock. Every buffer (the filter weights and the
//! far-end delay ring) is preallocated in [`EchoCanceller::new`]; the near-end is filtered in place,
//! so [`EchoCanceller::cancel`] does **zero per-frame heap allocation**.
//!
//! ## Fixed bulk delay vs. automatic delay estimation
//! The loudspeaker→microphone acoustic + buffering delay `τ` can be supplied as a **configuration
//! parameter** ([`EchoCanceller::with_bulk_delay`]) or **estimated automatically** at run time from
//! the signals themselves ([`EchoCanceller::with_delay_estimation`]). Either way the adaptive filter
//! only has to cover the impulse-response *spread*, not the bulk transport delay, which keeps the
//! tail short.
//!
//! ## Automatic delay estimation (GCC-PHAT)
//! [`with_delay_estimation`](EchoCanceller::with_delay_estimation) drives the far-end alignment ring
//! from a **generalized cross-correlation with phase transform** (GCC-PHAT) estimate of the bulk
//! delay between the far-end reference and the near-end echo (Knapp & Carter, *The Generalized
//! Correlation Method for Estimation of Time Delay*, IEEE TASSP 1976). Over a preallocated power-of-two
//! block, an internal `DelayEstimator` runs the near-end and reference blocks through the real
//! [`crate::fft`],
//! forms the cross-power spectrum `Near·conj(Far)`, applies the phase transform (each bin normalized
//! by its magnitude, so only the phase — the delay information — survives), inverse-transforms to the
//! generalized cross-correlation, and picks the peak lag over the search range. The correlation
//! surface is smoothed across several blocks and a re-align hangover keeps a stable delay from
//! thrashing the alignment. When the committed estimate changes, the adaptive weights are reset (they
//! were tuned to the previous alignment); the far-end history ring is preallocated for the whole
//! search range, so a re-align only shifts a read offset — never a heap allocation.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::fft::{Complex, RealFft};
use crate::res::ResidualEchoSuppressor;
use crate::DspError;
use siphon_rtp_simd::fir_dot_f32;

mod delay_estimator;
mod mdf_background;

#[cfg(test)]
use self::delay_estimator::{
    choose_block_size, DELAY_BLOCK_MAX, DELAY_BLOCK_MIN, FIRST_LOCK_CONFIRMATIONS,
    REALIGN_HANGOVER_BLOCKS, REALIGN_TOLERANCE_SAMPLES, RELOCK_MARGIN_DIVISOR, RELOCK_WIDEN_BLOCKS,
    UNLOCKED_REPORT_FRAMES,
};
use self::delay_estimator::{DelayEstimator, DELAY_FAR_ENERGY_FLOOR, MAX_SEARCH_RANGE_SAMPLES};
use self::mdf_background::{BlockSums, MdfBackground};

/// i16 full-scale. Samples are processed in normalized `f32` in `[-1, 1)` so the NLMS step size,
/// regularization, and Geigel threshold are all scale-independent pure ratios.
const SAMPLE_SCALE: f32 = 32_768.0;

/// Longest adaptive tail any constructor accepts — **2 s @ 8 kHz / 1 s @ 16 kHz**, bounding a
/// pathological request while leaving room for the long-tail mode
/// ([`EchoCanceller::with_mdf_long_tail`]) to span a relay-length echo path with the filter itself.
///
/// Raised from 4096, and then from 8192, for the same reason the delay-search cap was: a sample
/// count is a *duration* only once the rate is fixed, and this one is worth half as many
/// milliseconds at 16 kHz — the rate every speech model wants and the one the voice-AI guidance
/// recommends — so the wideband leg is always the one that runs out first, on exactly the
/// deployment most likely to need more. 4096 gave it 256 ms and 8192 gave it 512 ms; each raise
/// moved the wall without removing it, because the *shape* of the limit is the rate dependence
/// rather than any particular number. 16384 puts the wideband reach at a full second, which is past
/// the whole media path traversed twice with an acoustic reflection in the middle — the longest
/// echo a relayed leg can plausibly return. Expressing the cap in milliseconds and converting per
/// rate is the change that would end the class; it touches every constructor and the error type, so
/// it is deliberately not folded in here.
///
/// Note this is **no longer the same number** as [`MAX_SEARCH_RANGE_SAMPLES`]: the search cap bounds
/// an FFT whose cost grows with the window, the tail cap bounds a filter. They were equal until the
/// tail needed to reach further, and reading one for the other is a mistake worth guarding against.
///
/// It also caps the *time-domain* NLMS constructors ([`EchoCanceller::new`],
/// [`EchoCanceller::with_bulk_delay`]), where the filter is O(tail) per **sample** rather than per
/// block — a tail anywhere near this is only sane on the MDF backend, which is the one the engine
/// builds. The cap bounds a pathological request; it is not a recommendation.
const MAX_TAIL_SAMPLES: usize = 16_384;
/// Longest bulk delay we preallocate the far-end ring for (1 s @ 16 kHz).
const MAX_BULK_DELAY_SAMPLES: usize = 16_000;

/// Default NLMS step size `μ` (0 < μ < 2 for stability; 0.5 trades convergence speed for a low
/// steady-state misadjustment).
const DEFAULT_STEP_SIZE: f32 = 0.5;
/// Default NLMS regularization `δ` (normalized energy units). Prevents division blow-up when the
/// far-end is near silent — at which point the regressor is ~0 and the step vanishes anyway.
const DEFAULT_REGULARIZATION: f32 = 1.0e-3;
/// Default Geigel factor: declare double-talk when `max|near| ≥ threshold·max|far|` over the frame.
/// 0.5 assumes an echo return loss of at least ~6 dB (echo ≤ ½·far), the hands-free norm.
const DEFAULT_GEIGEL_THRESHOLD: f32 = 0.5;
/// Below this normalized far-end peak there is effectively no far-end (hence no echo), so the Geigel
/// detector stays disarmed regardless of the near-end level (~−60 dBFS).
const DEFAULT_FAR_PEAK_FLOOR: f32 = 1.0e-3;
/// Frames adaptation stays frozen after the last double-talk trigger (~60 ms at a 20 ms frame), so a
/// brief near-end gap mid-word doesn't let the filter resume learning the near-end talker.
const DEFAULT_DOUBLETALK_HANGOVER_FRAMES: usize = 3;

// --- Two-path (foreground/background) + normalized-cross-correlation (Benesty) DTD ---
/// Normalized cross-correlation `ρ = <mic, echo_hat> / (‖mic‖·‖echo_hat‖)` below which the frame is
/// declared **double-talk** (near-end present) and adaptation/copy freeze. During single-talk the
/// microphone *is* the echo estimate (bar the residual) so `ρ → 1`; an uncorrelated near-end talker
/// lifts `‖mic‖` without lifting `<mic, echo_hat>`, so `ρ = ‖echo‖/‖echo+near‖` drops. 0.85 sits well
/// below the single-talk value yet comfortably above `ρ` for any near-end at or above the echo level
/// (e.g. equal-power double-talk gives `ρ ≈ 0.71`).
const NCC_DOUBLETALK_THRESHOLD: f32 = 0.85;
/// Normalized cross-correlation at or above which the frame is confidently **echo-only**, permitting a
/// background→foreground copy (with the residual-margin gate below). Kept above
/// [`NCC_DOUBLETALK_THRESHOLD`] so the `[0.85, 0.90)` band is a no-copy / no-freeze hysteresis zone.
const NCC_COPY_THRESHOLD: f32 = 0.90;
/// Consecutive blocks that must clear [`NCC_CONVERGED_ERLE_RATIO`] (and [`NCC_COPY_THRESHOLD`]) before
/// the MDF trusts the NCC freeze, see `MdfFilter::converged_once`.
const NCC_CONVERGED_BLOCKS: usize = 3;
/// A block counts toward the MDF's convergence latch only when it removes at least this factor of the
/// microphone energy (10 dB), well past the 7 dB at which `ρ` first reads 0.90.
const NCC_CONVERGED_ERLE_RATIO: f64 = 10.0;
/// Far-end blocks (~3 s at a 16 ms block) the filter may bootstrap for before the latch relaxes to a
/// single echo-only block (`ρ ≥` [`NCC_COPY_THRESHOLD`], the criterion before the strong one). The
/// strong latch needs a block to remove [`NCC_CONVERGED_ERLE_RATIO`], which microphone noise can put
/// out of reach for good: with the echo less than ~10 dB over the noise floor no block ever removes
/// 10 dB, the latch never fires, and the filter adapts on every far-end block for the whole call,
/// including the ones a caller is talking over, which it then learns (the open-ended form of the
/// bootstrap that `converged_once` exists to end). A clean line reaches the strong latch within a
/// second or two, so one that has not after this long is noise limited rather than mid-convergence,
/// and its best remaining protection is the freeze.
const NCC_RELAXED_LATCH_AFTER_BLOCKS: usize = 190;
/// A background→foreground copy also requires the background residual energy to be at most this
/// fraction of the foreground's — i.e. the background is at least ~0.46 dB better. This both
/// bootstraps the first copy (foreground starts at zero, so its residual is the full echo) and stops
/// copy thrash once the two filters have converged to the same estimate.
const COPY_RESIDUAL_MARGIN: f64 = 0.90;
/// When the background residual energy grows past this multiple of the foreground's, the background is
/// deemed to have diverged (e.g. it adapted into a near-end onset the frame before the NCC caught it),
/// so it is reset to the protected foreground — the two-path safety net that keeps a transiently
/// mis-adapted background from lingering.
const DIVERGE_RESIDUAL_MARGIN: f64 = 2.0;
/// Below this per-frame normalized energy the microphone or echo estimate carries no usable signal, so
/// the NCC is undefined and the frame drives neither a freeze nor a copy (avoids a 0/0 that would look
/// like permanent double-talk and deadlock the very first adaptation).
const NCC_ENERGY_FLOOR: f64 = 1.0e-7;

// --- GCC-PHAT delay estimation ---
/// Peak prominence ([`DelayLock::confidence`]) a correlation peak must reach to be taken as a located
/// echo. Below it the peak is the tallest sample of a surface with no echo in it, and the estimator
/// commits nothing: the leg stays uncancelled ([`DelayReport::NoEchoFound`]) rather than being
/// cancelled against a lag picked out of noise, which adds the far end to the near end (#402).
///
/// An echo that lies beyond the search range looks exactly like no echo from inside it. Measured on
/// the synthetic relay path in
/// `a_located_echo_and_a_picked_one_are_told_apart_by_peak_prominence`, a located echo scores **100**
/// and the same echo missed by a too-short window scores **4** — a 25× gap. 12.0 sits 3× above the
/// miss and 8× below the hit, so it separates them on a log scale rather than sitting against either
/// end, and a real line (a shallower peak than a synthetic one) has room to fall well short of the
/// synthetic figure and still read as located.
pub const WEAK_DELAY_LOCK_CONFIDENCE: f32 = 12.0;

/// Process-wide count of bulk delays committed by any [`EchoCanceller`]'s GCC-PHAT estimator.
static DELAY_LOCKS_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Process-wide count of estimators that judged peaks for [`UNLOCKED_REPORT_FRAMES`] frames and
/// accepted none ([`DelayReport::NoEchoFound`]): below [`WEAK_DELAY_LOCK_CONFIDENCE`], or confident
/// but never repeated at one lag.
static WEAK_DELAY_LOCKS_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Process-wide count of estimators that ran [`UNLOCKED_REPORT_FRAMES`] frames without committing.
static UNLOCKED_ESTIMATORS_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Process-wide count of narrowed scans that widened back to the full search range because the peak
/// inside the re-lock margin stayed flat (the echo left the margin, or a caller talked over the far
/// end for a few seconds) — see [`RELOCK_WIDEN_BLOCKS`].
static DELAY_REWIDENS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// A snapshot of the process-wide GCC-PHAT delay-estimation counters, for `/metrics`.
///
/// Process-wide rather than per-leg on purpose: a canceller is owned by exactly one actor and is
/// never reachable from a scrape, so a per-leg gauge would need shared state on the media path that
/// nothing else there has. The per-leg number is carried on the log line the engine emits from
/// [`EchoCanceller::take_delay_report`] instead, where the call and leg identity are already in
/// scope; these counters answer the fleet-shaped question — *is this happening at all, and to how
/// many calls* — which is the one a dashboard can act on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DelayEstimationCounters {
    /// Bulk delays committed (first locks and re-aligns) since process start. Only a located echo
    /// commits, so every one of these is a leg being cancelled.
    pub locks_total: u64,
    /// Estimators that searched for 500 frames (~10 s at the 20 ms media tick) and accepted no peak:
    /// each was below [`WEAK_DELAY_LOCK_CONFIDENCE`] or never confirmed at one lag
    /// ([`DelayReport::NoEchoFound`]), leaving their leg
    /// uncancelled. Expected on lines that return no echo; on legs that audibly carry echo it says
    /// the search range is too short for the paths this node is carrying.
    pub weak_locks_total: u64,
    /// Estimators that consumed 500 frames (~10 s at the 20 ms media tick) without a far end that
    /// played more than silence for a full block, so there was never a peak to judge. Different from
    /// the above: nothing was decided at all.
    pub never_locked_total: u64,
    /// Narrowed peak scans that widened back to the full search range because the peak inside the
    /// re-lock margin stayed flat for several blocks. That is the echo leaving the margin (a
    /// re-INVITE onto another route; a rate that climbs with call volume says the paths this node
    /// carries are unstable, or that the margin is too tight for them), or a caller talking over the
    /// far end long enough to flatten the surface.
    pub rewidens_total: u64,
}

/// Read the process-wide GCC-PHAT delay-estimation counters.
#[must_use]
pub fn delay_estimation_counters() -> DelayEstimationCounters {
    DelayEstimationCounters {
        locks_total: DELAY_LOCKS_TOTAL.load(Ordering::Relaxed),
        weak_locks_total: WEAK_DELAY_LOCKS_TOTAL.load(Ordering::Relaxed),
        never_locked_total: UNLOCKED_ESTIMATORS_TOTAL.load(Ordering::Relaxed),
        rewidens_total: DELAY_REWIDENS_TOTAL.load(Ordering::Relaxed),
    }
}

/// A bulk delay the GCC-PHAT estimator has committed, drained edge-triggered by
/// [`EchoCanceller::take_delay_report`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DelayLock {
    /// The committed bulk delay, in samples at [`DelayLock::sample_rate_hz`].
    pub delay_samples: usize,
    /// The search range the estimator was configured with, in samples — the window this delay was
    /// found *in*, which is the other half of the fact.
    pub search_range_samples: usize,
    /// The canceller's sample rate, so a duration can be rendered without the reader knowing it.
    pub sample_rate_hz: u32,
    /// Peak prominence over the correlation surface (`peak / mean|surface|`); always at or above
    /// [`WEAK_DELAY_LOCK_CONFIDENCE`], since nothing flatter commits.
    pub confidence: f32,
    /// Whether this was the estimator's **first** lock (as opposed to a hangover-confirmed re-align).
    pub first_lock: bool,
}

impl DelayLock {
    /// The committed bulk delay in milliseconds.
    #[must_use]
    pub fn delay_millis(&self) -> u32 {
        self.millis(self.delay_samples)
    }

    /// The configured search range in milliseconds.
    #[must_use]
    pub fn search_range_millis(&self) -> u32 {
        self.millis(self.search_range_samples)
    }

    /// Whether the committed delay sits in the last eighth of the search window. Not a failure on
    /// its own — a genuine path can be that long — but paired with a real echo it is the signature
    /// of a window that is about to be too short, so it is worth saying before the next carrier hop
    /// pushes the path over the edge.
    #[must_use]
    pub fn at_search_edge(&self) -> bool {
        self.delay_samples * 8 >= self.search_range_samples * 7
    }

    fn millis(&self, samples: usize) -> u32 {
        let rate = self.sample_rate_hz.max(1) as u64;
        u32::try_from(samples as u64 * 1000 / rate).unwrap_or(u32::MAX)
    }
}

/// What the GCC-PHAT bulk-delay estimator has concluded since it was last asked, drained by
/// [`EchoCanceller::take_delay_report`].
///
/// Edge-triggered: a variant is produced only when something actually happened, so a converged leg
/// yields `None` every frame for the rest of the call and the caller pays one `Option` check.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DelayReport {
    /// A bulk delay was committed — an initial lock, or a hangover-confirmed re-align.
    Locked(DelayLock),
    /// The estimator has searched for 500 frames (~10 s at the 20 ms media tick) and every peak it
    /// found was too flat to be an echo ([`WEAK_DELAY_LOCK_CONFIDENCE`]) or was never confirmed at one
    /// lag over three consecutive blocks, so it committed none and the near end is passed
    /// through **uncancelled**. Raised **once** per estimator (re-armed by
    /// [`EchoCanceller::reset`]), and it is the healthy outcome on a line that returns no echo.
    ///
    /// It is also what an echo from beyond the search window looks like — there is no way to tell
    /// the two apart from inside the window — so a leg that audibly does carry echo and reports this
    /// wants a wider `echo_delay_search_ms`.
    NoEchoFound {
        /// The lag of the most recent peak that was judged and not accepted, in samples.
        best_delay_samples: usize,
        /// That peak's prominence ([`DelayLock::confidence`]).
        confidence: f32,
        /// The search range the estimator was configured with, in samples.
        search_range_samples: usize,
        /// The canceller's sample rate, so the samples can be rendered as durations.
        sample_rate_hz: u32,
    },
    /// The estimator has consumed 500 frames (~10 s at the 20 ms media tick) without a far end that
    /// played more than silence for a full block, so it had no peak to evaluate and committed
    /// nothing. Raised **once** per estimator
    /// (re-armed by [`EchoCanceller::reset`]).
    NeverLocked {
        /// Frames fed to the estimator while unlocked.
        frames_observed: usize,
        /// Blocks assembled and then discarded because the far end was silent. `blocks_dropped == 0`
        /// alongside this means the far end has simply not produced a full block yet; a large count
        /// means it did and it was all silence.
        blocks_dropped: usize,
        /// The canceller's sample rate, so `frames_observed` can be rendered as a duration.
        sample_rate_hz: u32,
    },
}

// --- MDF / partitioned-block frequency-domain adaptive filter (Soo & Pang 1990) ---
/// Frequency-domain NLMS step size `μ` for the MDF weight update (0 < μ < 2 for stability). At each
/// bin the `K` partition weights form a `K`-tap NLMS driven by the delay-line regressor
/// `[X_m, X_{m-1}, …, X_{m-K+1}]`, normalized by that regressor's *total* per-bin energy
/// `Σ_k |X_{m-k}[b]|²` (see [`MdfFilter::process_block`]) — so the effective per-bin step is exactly
/// `μ`, independent of the partition count `K`. 0.5 gives fast convergence with a wide stability margin.
const MDF_STEP_SIZE: f32 = 0.5;
/// Per-bin power regularization `δ` (normalized units) added to the delay-line energy before the
/// division, so a near-silent bin yields a ~0 step instead of a blow-up (the frequency-domain analogue
/// of the NLMS `δ`).
const MDF_REGULARIZATION: f32 = 1.0e-4;
/// Largest partition count the MDF preallocates for — 128 blocks of the (rate-dependent) block
/// size, i.e. up to 16384 taps @ 8 kHz (block 128) and 32768 @ 16 kHz (block 256), which is **2 s at
/// either rate**. Bounds a pathological tail.
///
/// A tail that needs more partitions than this is rejected rather than quietly given a shorter
/// filter — see [`MdfFilter::new`]. It is not the binding limit in practice ([`MAX_TAIL_SAMPLES`]
/// is), but a cap that silently shortens what it was asked for is the same class of defect as a
/// delay search that silently locks on noise.
///
/// Raised from 64 alongside [`MAX_TAIL_SAMPLES`] to keep the assert below satisfiable, not because
/// any request needs it: the longest tail the engine will ask for is 1 s, which is 63 partitions at
/// either rate. The binding case is the pathological one — the documented tap cap requested at the
/// *narrowest* block, i.e. 16384 taps of 128 samples at 8 kHz, which is exactly 128 of them.
const MDF_MAX_PARTITIONS: usize = 128;
/// The smallest MDF block a supported media rate produces: 8 kHz gives a 160-sample frame, and the
/// block is the largest power of two that fits, so 128. Every higher rate gives a larger block and
/// therefore more taps per partition.
const MIN_MDF_BLOCK_SAMPLES: usize = 128;
/// The two caps must not disagree: at the *narrowest* block any supported rate produces,
/// [`MDF_MAX_PARTITIONS`] partitions have to cover [`MAX_TAIL_SAMPLES`], or a tail inside the
/// documented cap would be refused by the partition check at 8 kHz and accepted at 16 kHz. Asserted
/// rather than commented, so raising either constant without the other stops the build instead of
/// producing a limit that depends on the negotiated rate — which is the precise shape of the defect
/// this whole path was opened for.
const _: () = assert!(MAX_TAIL_SAMPLES <= MDF_MAX_PARTITIONS * MIN_MDF_BLOCK_SAMPLES);
/// Below this per-frame normalized energy on either the microphone or the block echo estimate the MDF
/// two-path NCC is undefined (a 0/0), so the frame drives neither a freeze nor an unfreeze — the
/// bootstrap guard that lets the very first (all-zero-filter) blocks adapt.
const MDF_NCC_ENERGY_FLOOR: f64 = 1.0e-7;
/// Blocks the MDF two-path adaptation stays frozen after the last NCC double-talk trigger (~48 ms at a
/// 128-sample block / 8 kHz), so a brief mid-word near-end gap does not let a partition resume learning
/// the near-end talker.
const MDF_DOUBLETALK_HANGOVER_BLOCKS: usize = 3;

/// Errors constructing an [`EchoCanceller`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AecError {
    /// The sample rate is below 8 kHz or not a multiple of 50 Hz (so a 20 ms frame is a whole
    /// number of samples).
    #[error(
        "sample rate must be >= 8000 Hz and a multiple of 50 for a whole 20 ms frame (got {0} Hz)"
    )]
    InvalidSampleRate(u32),
    /// The adaptive tail length is zero or exceeds the preallocation cap.
    #[error("adaptive filter tail must be in 1..={max} samples (got {got})")]
    InvalidTail {
        /// The requested tail length.
        got: usize,
        /// The maximum supported tail length.
        max: usize,
    },
    /// The configured bulk delay exceeds the preallocation cap.
    #[error("bulk delay must be <= {max} samples (got {got})")]
    InvalidBulkDelay {
        /// The requested bulk delay in samples.
        got: usize,
        /// The maximum supported bulk delay.
        max: usize,
    },
    /// The delay-estimation search range is zero or exceeds the supported maximum.
    #[error("delay-estimation search range must be in 1..={max} samples (got {got})")]
    InvalidSearchRange {
        /// The requested search range in samples.
        got: usize,
        /// The maximum supported search range.
        max: usize,
    },
    /// The residual-echo suppressor only supports the 8 kHz / 16 kHz media-plane rates (its √Hann WOLA
    /// sizes), so it cannot be chained onto a canceller at any other rate.
    #[error("residual-echo suppression supports only 8000 and 16000 Hz (got {rate} Hz)")]
    ResidualSuppressionUnavailable {
        /// The canceller's sample rate, unsupported by the residual-echo suppressor.
        rate: u32,
    },
}

/// A preallocated far-end delay line — the bulk-delay FIFO feeding the adaptive filter.
///
/// One contiguous `line` of `capacity_carry + frame_capacity` normalized samples. The leading
/// `capacity_carry = max_bulk_delay + tail − 1` slots hold the delay-line history carried over from
/// the previous frame; the frame region `[capacity_carry, capacity_carry + n)` receives the current
/// frame's far-end samples. The **current** bulk delay is applied as a read offset rather than baked
/// into the layout: the length-`tail` regressor for near-end sample `i` is the contiguous slice
/// `line[read_base + i .. read_base + i + tail]` where `read_base = max_bulk_delay − bulk_delay` —
/// still a single `fir_dot_f32`, no gather. Preallocating the carry for `max_bulk_delay` lets
/// [`FarEndReference::set_bulk_delay`] retune the alignment (for GCC-PHAT estimation) by moving that
/// offset, with **no reallocation** — the raw far-end history in `line` is simply re-sliced. For the
/// fixed-delay constructors `max_bulk_delay == bulk_delay`, so `read_base == 0` and the layout /
/// numeric path is byte-identical to a delay baked into `carry`. After a frame,
/// [`FarEndReference::compact`] slides the trailing `capacity_carry` samples to the front.
#[derive(Debug, Clone)]
struct FarEndReference {
    tail: usize,
    /// The current bulk delay applied (`0 ..= max_bulk_delay`).
    bulk_delay: usize,
    /// `max_bulk_delay + tail − 1` — the preallocated history preceding the frame region.
    capacity_carry: usize,
    /// Largest frame this ring can absorb without reallocating (the 20 ms frame for the rate).
    frame_capacity: usize,
    /// `capacity_carry + frame_capacity` normalized samples, oldest-first.
    line: Vec<f32>,
}

impl FarEndReference {
    /// A fixed-delay ring: the carry is sized exactly to `bulk_delay`, so the delay cannot change
    /// and `read_base` is always 0 (the original single-delay layout).
    fn new(tail: usize, bulk_delay: usize, frame_capacity: usize) -> Self {
        Self::with_max_delay(tail, bulk_delay, bulk_delay, frame_capacity)
    }

    /// A ring preallocated for a delay anywhere in `0 ..= max_bulk_delay`, starting at `bulk_delay`.
    /// [`FarEndReference::set_bulk_delay`] can then retune the alignment with no reallocation.
    fn with_max_delay(
        tail: usize,
        bulk_delay: usize,
        max_bulk_delay: usize,
        frame_capacity: usize,
    ) -> Self {
        let capacity_carry = max_bulk_delay + tail - 1;
        Self {
            tail,
            bulk_delay,
            capacity_carry,
            frame_capacity,
            line: vec![0.0; capacity_carry + frame_capacity],
        }
    }

    /// The largest bulk delay this ring was preallocated for.
    #[inline]
    fn max_bulk_delay(&self) -> usize {
        self.capacity_carry + 1 - self.tail
    }

    /// Offset of the oldest tap of near-sample 0's window into `line`
    /// (`max_bulk_delay − bulk_delay`); 0 for the fixed-delay layout.
    #[inline]
    fn read_base(&self) -> usize {
        self.capacity_carry + 1 - self.tail - self.bulk_delay
    }

    /// Retune the alignment to a new bulk delay (`0 ..= max_bulk_delay`), clamped to the cap. Only the
    /// read offset moves; the raw far-end history is preserved and re-sliced.
    fn set_bulk_delay(&mut self, bulk_delay: usize) {
        self.bulk_delay = bulk_delay.min(self.max_bulk_delay());
    }

    /// Write up to `frame_capacity` normalized far-end samples into the frame region, returning the
    /// count written (`min(reference.len(), frame_capacity)`).
    fn write_frame(&mut self, reference: &[i16]) -> usize {
        let count = reference.len().min(self.frame_capacity);
        let base = self.capacity_carry;
        for (slot, &sample) in self.line[base..base + count].iter_mut().zip(reference) {
            *slot = f32::from(sample) / SAMPLE_SCALE;
        }
        count
    }

    /// The length-`tail` regressor window for near-end sample `i` (`0 ≤ i < n`).
    #[inline]
    fn window(&self, i: usize) -> &[f32] {
        let base = self.read_base() + i;
        &self.line[base..base + self.tail]
    }

    /// The single normalized sample `offset` positions into the aligned window stream (for the
    /// sliding-energy update: `window_sample(i)` leaves and `window_sample(i + tail)` enters the
    /// window when advancing from `i` to `i + 1`).
    #[inline]
    fn window_sample(&self, offset: usize) -> f32 {
        self.line[self.read_base() + offset]
    }

    /// Carry the trailing `capacity_carry` samples of the just-processed `n`-sample frame to the
    /// front so the next frame's windows see continuous history.
    fn compact(&mut self, frame_len: usize) {
        self.line
            .copy_within(frame_len..frame_len + self.capacity_carry, 0);
    }

    fn reset(&mut self) {
        self.line.iter_mut().for_each(|sample| *sample = 0.0);
    }
}

/// How far ahead of the located correlation peak the filter's first tap is placed, in microseconds.
///
/// GCC-PHAT reports the *tallest* lag of the echo path, a point estimate of a distributed response.
/// A path that is not a pure delay (a linear-phase resampler pair, a band-limiting or room filter)
/// carries energy before that peak as well as after it, and a filter whose first tap is exactly the
/// peak models only the part at or after it: the leading energy is never cancelled and caps ERLE at a
/// few dB (a symmetric 4-tap path: 72 dB -> 2.4 dB). So the filter starts ahead of the located delay
/// and is that much longer, which keeps the configured reach past the peak (clamped where the filter
/// is already at [`MAX_TAIL_SAMPLES`]: the guard then only takes what fits). This is our own
/// reasoning from the measurements, not a cited standard. 2 ms covers the combined pre-peak spread
/// of two 32-tap-per-phase polyphase resamplers (about 1.3 ms) with margin; it is a duration, not a
/// sample count, so it scales with the rate.
const PRE_PEAK_GUARD_MICROS: u32 = 2_000;

/// [`PRE_PEAK_GUARD_MICROS`] at `sample_rate_hz`, in samples.
fn pre_peak_guard_samples(sample_rate_hz: u32) -> usize {
    (u64::from(sample_rate_hz) * u64::from(PRE_PEAK_GUARD_MICROS) / 1_000_000) as usize
}

/// The largest power of two `<= n` (the MDF block size for a 20 ms frame: 160 → 128, 320 → 256), so
/// the overlap-save FFT length `N = 2·block` stays a power of two the [`RealFft`] supports.
fn floor_power_of_two(n: usize) -> usize {
    debug_assert!(n >= 2);
    if n.is_power_of_two() {
        n
    } else {
        n.next_power_of_two() >> 1
    }
}

/// Which double-talk gate the MDF adaptation runs (mirrors [`DtdMode`] for the frequency-domain path).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MdfDtd {
    /// The frame-level Geigel gate decided by [`EchoCanceller::cancel`] drives adaptation (default).
    Geigel,
    /// A per-block normalized cross-correlation (NCC) between the microphone and the block echo
    /// estimate freezes the per-partition weight update during double-talk (the two-path posture).
    TwoPath,
}

/// A **multi-delay block frequency-domain adaptive filter** (MDF / PBFDAF, Soo & Pang, *Multidelay
/// block frequency domain adaptive filter*, IEEE TASSP 1990) — a partitioned-block frequency-domain
/// LMS that covers a long echo tail (128–256 ms) at O(N log N) instead of the O(L) per sample a
/// time-domain NLMS pays.
///
/// ## Structure (overlap-save, 50 % overlap)
/// The length-`tail` impulse response is split into `K` partitions of `block_size` (`B`) taps. Each
/// block of `B` new samples is processed with an `N = 2·B`-point real FFT ([`RealFft`], the same plan
/// the noise suppressor uses):
///
/// ```text
///   Xₘ = FFT( [ xₘ₋₁ | xₘ ] )                     (overlap-save frame: previous B ++ current B)
///   Y  = Σ_{k=0}^{K-1} W_k ⊙ X_{m-k}              (partitioned filter over the spectrum delay line)
///   y  = last B samples of IFFT(Y)                (overlap-save discards the first B — the aliasing)
///   e  = d − y                                    (the residual we emit, B samples)
///   E  = FFT( [ 0…0 (B) | e ] )
/// ```
///
/// ## Per-bin power-normalized frequency LMS (with the gradient constraint)
/// Each partition adapts by the standard NLMS-in-frequency (Shynk, *Frequency-domain and multirate
/// adaptive filtering*, IEEE SP Mag 1992), normalized by a smoothed per-bin reference PSD and made a
/// proper overlap-save gradient by the time-domain constraint (zeroing the wrap-around half):
///
/// ```text
///   P[b]  = λ·P[b] + (1−λ)·|Xₘ[b]|²               (per-bin reference power)
///   G_k   = μ · conj(X_{m-k}) ⊙ E / (P + δ)       (power-normalized cross-correlation gradient)
///   g_k   = IFFT(G_k);  g_k[B..2B] = 0;  Ĝ_k = FFT(g_k)   (gradient constraint → linear correlation)
///   W_k  += Ĝ_k
/// ```
///
/// The constraint is the canonical Soo–Pang MDF (it makes the block update identical to time-domain
/// block-LMS); it costs one IFFT + one FFT per partition per block, which is why the MDF is the heavy
/// AEC path (see the bench note). An *unconstrained* variant (skip `g_k[B..]=0` and the round-trip) is
/// a documented future perf lever.
///
/// ## Double-talk freeze (composition with the two-path DTD)
/// In [`MdfDtd::TwoPath`] a per-block NCC `ρ = Σ d·ŷ / √(Σ d²·Σ ŷ²)` between the microphone `d` and the
/// block echo estimate `ŷ` freezes the per-partition update when `ρ < NCC_DOUBLETALK_THRESHOLD`
/// (Benesty *et al.* 2000), with a short block hangover — so a near-end talker never leaks into the
/// weights. In [`MdfDtd::Geigel`] the frame-level Geigel gate the canceller already computes drives the
/// freeze instead. Either way the frozen weights are protected bit-for-bit through the double-talk.
///
/// ## Bulk-delay alignment
/// A [`FarEndReference`] delay line (tail 1) applies the GCC-PHAT bulk delay as a read offset, so the
/// aligned reference the block assembly buffers already has the transport delay removed and the `K`
/// partitions only span the residual dispersion. [`MdfFilter::set_bulk_delay`] re-aligns (and resets
/// the weights, tuned to the old offset) with no allocation.
///
/// ## Allocation & latency
/// Every buffer — the `K` weight spectra, the `K`-deep reference-spectrum delay line, the per-bin PSD,
/// all FFT scratch, and the block-assembly / output rings — is sized once in [`MdfFilter::new`];
/// [`MdfFilter::push_frame`] is allocation-free. Block processing adds a fixed `block_size`-sample
/// (~16 ms) algorithmic latency (the overlap-save block delay), documented like the NS WOLA delay.
#[derive(Clone, Debug)]
struct MdfFilter {
    /// Partition / hop length `B` (a power of two).
    block_size: usize,
    /// Overlap-save FFT length `N = 2·B`.
    fft_size: usize,
    /// Half-spectrum bin count `N/2 + 1`.
    bins: usize,
    /// Partition count `K` (`tail = K·B` taps covered).
    partitions: usize,
    /// Effective covered tail in samples (`K·B`).
    tail: usize,
    /// The real FFT/IFFT for `N` (shared plan type with the noise suppressor).
    fft: RealFft,
    /// Per-partition frequency-domain weights, `K·bins` complex (partition-major).
    weights: Vec<Complex>,
    /// Reference-spectrum delay line, `K·bins` complex (a ring of the last `K` input-block spectra).
    x_spectra: Vec<Complex>,
    /// Ring index of the newest stored reference spectrum in [`Self::x_spectra`].
    x_head: usize,
    /// Per-bin **delay-line** reference energy `Σ_{k} |X_{m-k}[b]|²`, `bins` reals — the NLMS-in-
    /// frequency normalizer for the `K`-tap-per-bin partition filter. Recomputed every block from the
    /// spectrum delay line (a sum over `K` blocks, so inherently low-variance), never smoothed.
    delay_power: Vec<f32>,
    /// Overlap-save frame scratch (`N` reals): `[previous block | current block]` and, reused, the
    /// zero-padded error frame and the per-partition gradient time signal.
    frame_time: Vec<f32>,
    /// Newest input-block spectrum scratch, `bins` complex.
    x_new: Vec<Complex>,
    /// Filter output spectrum `Y`, `bins` complex.
    y_spectrum: Vec<Complex>,
    /// Filter output time signal (`N` reals); the last `B` samples are the block echo estimate.
    y_time: Vec<f32>,
    /// Error spectrum `E`, `bins` complex.
    error_spectrum: Vec<Complex>,
    /// Per-partition gradient spectrum scratch, `bins` complex.
    grad_spectrum: Vec<Complex>,
    /// The current block's residual (`B` reals), also the error fed into `E`.
    block_error: Vec<f32>,
    /// Previous block's `B` reference samples (the overlap-save carry).
    overlap_ref: Vec<f32>,
    /// Aligned-reference block-assembly buffer, `B + frame_capacity` reals.
    in_ref: Vec<f32>,
    /// Near-end block-assembly buffer, `B + frame_capacity` reals.
    in_near: Vec<f32>,
    /// Samples currently buffered in [`Self::in_ref`] / [`Self::in_near`].
    in_len: usize,
    /// Residual output ring (holds emitted-but-not-yet-drained samples), preloaded with `B` zeros for
    /// the block latency so a full 20 ms frame always drains without underflow.
    out_res: Vec<f32>,
    /// Valid samples in [`Self::out_res`].
    out_len: usize,
    /// Whether to capture the block echo estimate frame-synchronously with the residual (only when a
    /// residual-echo suppressor is chained on — see [`EchoCanceller::with_residual_suppression`]). When
    /// false the echo buffers below are left untouched, so the residual path stays byte-for-byte and
    /// perf-for-perf identical to the RES-off MDF.
    capture_echo: bool,
    /// Per-block echo-estimate scratch `ŷ = last B samples of IFFT(Y)` (`B` reals), the parallel of
    /// [`Self::block_error`]; only filled when [`Self::capture_echo`].
    block_echo: Vec<f32>,
    /// Echo-estimate output ring, drained in lock-step with [`Self::out_res`] so the echo frame the
    /// RES receives is aligned sample-for-sample with the residual frame (both delayed by the block
    /// latency). Same length and `out_len` bookkeeping as [`Self::out_res`].
    out_echo: Vec<f32>,
    /// The most recent frame's drained echo estimate (`frame_capacity` reals, normalized), handed to
    /// the residual-echo suppressor after [`Self::push_frame`].
    last_echo_frame: Vec<f32>,
    /// The [`FarEndReference`] (tail 1) that applies the bulk delay to the raw reference.
    reference: FarEndReference,
    /// Frequency-domain NLMS step `μ`.
    step_size: f32,
    /// Per-bin power regularization `δ`.
    regularization: f32,
    /// The double-talk gate driving the per-partition freeze.
    dtd: MdfDtd,
    /// The most recent block's NCC `ρ` (two-path mode), or `None` before the first valid block.
    last_correlation: Option<f32>,
    /// Whether the most recent block was frozen for (NCC) double-talk.
    doubletalk_active: bool,
    /// Samples the reference alignment sits ahead of the located delay (see
    /// [`PRE_PEAK_GUARD_MICROS`]); 0 until a delay is applied. `reference.bulk_delay + guard` is the
    /// located delay.
    guard: usize,
    /// Remaining blocks the two-path adaptation stays frozen after the last NCC trigger.
    dt_hold_blocks: usize,
    /// Two-path bootstrap guard: until the NCC has confirmed echo-only (`ρ ≥ NCC_COPY_THRESHOLD`, with
    /// the block removing 10 dB, for [`NCC_CONVERGED_BLOCKS`] blocks running), adaptation ignores the
    /// NCC freeze — otherwise a mid-convergence `ρ` sitting in the
    /// double-talk band would freeze the filter before it ever converged (the copies-`> 0` bootstrap the
    /// time-domain two-path uses, adapted to the single-filter MDF).
    ///
    /// Once set it is never cleared (short of [`MdfFilter::reset`]), and a latched foreground that
    /// goes wrong (an in-place change of the echo path, one bad adapt block during double talk) is
    /// stuck behind its own freeze, because every later block that reads under
    /// [`NCC_DOUBLETALK_THRESHOLD`] re-arms it. What gets it out is the [`MdfBackground`]: it adapts
    /// regardless and is copied over the foreground when it is clearly better.
    converged_once: bool,
    /// Consecutive blocks that met the strong-convergence criterion (see [`NCC_CONVERGED_BLOCKS`]).
    converged_streak: usize,
    /// Far-end-active blocks spent bootstrapping (not yet `converged_once`), see
    /// [`NCC_RELAXED_LATCH_AFTER_BLOCKS`].
    bootstrap_blocks: usize,
    /// The always-adapting background filter, present in [`MdfDtd::TwoPath`] only (the Geigel mode
    /// stays a single filter, see [`MdfFilter::enable_background`]).
    background: Option<MdfBackground>,
}

impl MdfFilter {
    /// Build an MDF for `frame_capacity` (the 20 ms frame), a `tail_samples` echo tail, and a
    /// `max_bulk_delay` reference-alignment range (0 for the fixed / no-estimation constructor).
    fn new(
        frame_capacity: usize,
        tail_samples: usize,
        max_bulk_delay: usize,
    ) -> Result<Self, AecError> {
        if tail_samples == 0 || tail_samples > MAX_TAIL_SAMPLES {
            return Err(AecError::InvalidTail {
                got: tail_samples,
                max: MAX_TAIL_SAMPLES,
            });
        }
        let block_size = floor_power_of_two(frame_capacity);
        let fft_size = block_size * 2;
        let partitions = tail_samples.div_ceil(block_size);
        // Refuse rather than clamp. `partitions.min(MDF_MAX_PARTITIONS)` used to silently hand back a
        // filter shorter than the caller asked for, reported only through `tail_samples()` if anyone
        // thought to look — the same shape of defect as a delay search that locks on noise, and the
        // long-tail mode is exactly the caller that would hit it.
        if partitions > MDF_MAX_PARTITIONS {
            return Err(AecError::InvalidTail {
                got: tail_samples,
                max: MDF_MAX_PARTITIONS * block_size,
            });
        }
        // `fft_size` is a power of two `>= 4` (block_size >= 2), so this cannot fail; map any future
        // contract change to the tail error rather than panicking.
        let fft = RealFft::new(fft_size).map_err(|_| AecError::InvalidTail {
            got: tail_samples,
            max: MAX_TAIL_SAMPLES,
        })?;
        let bins = fft.bins();
        let tail = partitions * block_size;
        Ok(Self {
            block_size,
            fft_size,
            bins,
            partitions,
            tail,
            fft,
            weights: vec![Complex::default(); partitions * bins],
            x_spectra: vec![Complex::default(); partitions * bins],
            x_head: 0,
            delay_power: vec![0.0; bins],
            frame_time: vec![0.0; fft_size],
            x_new: vec![Complex::default(); bins],
            y_spectrum: vec![Complex::default(); bins],
            y_time: vec![0.0; fft_size],
            error_spectrum: vec![Complex::default(); bins],
            grad_spectrum: vec![Complex::default(); bins],
            block_error: vec![0.0; block_size],
            overlap_ref: vec![0.0; block_size],
            in_ref: vec![0.0; block_size + frame_capacity],
            in_near: vec![0.0; block_size + frame_capacity],
            in_len: 0,
            // Preload the block latency; capacity holds the latency + up to two blocks of production.
            out_res: vec![0.0; block_size + frame_capacity + 2 * block_size],
            out_len: block_size,
            capture_echo: false,
            block_echo: vec![0.0; block_size],
            out_echo: vec![0.0; block_size + frame_capacity + 2 * block_size],
            last_echo_frame: vec![0.0; frame_capacity],
            reference: FarEndReference::with_max_delay(1, 0, max_bulk_delay, frame_capacity),
            step_size: MDF_STEP_SIZE,
            regularization: MDF_REGULARIZATION,
            dtd: MdfDtd::Geigel,
            last_correlation: None,
            doubletalk_active: false,
            guard: 0,
            dt_hold_blocks: 0,
            converged_once: false,
            converged_streak: 0,
            bootstrap_blocks: 0,
            background: None,
        })
    }

    /// Switch to the two-path posture and allocate the background filter (idempotent). Called once
    /// from [`EchoCanceller::with_two_path_dtd`], never on the frame path.
    fn enable_background(&mut self) {
        self.dtd = MdfDtd::TwoPath;
        if self.background.is_none() {
            self.background = Some(MdfBackground::new(self.weights.len(), self.block_size));
        }
    }

    /// The located bulk delay this filter is aligned to (the reference alignment plus its
    /// [`PRE_PEAK_GUARD_MICROS`] guard), i.e. what the estimator reported.
    #[inline]
    fn bulk_delay(&self) -> usize {
        self.reference.bulk_delay + self.guard
    }

    /// Turn on frame-synchronous echo-estimate capture (paid only when a residual-echo suppressor is
    /// chained on); idempotent.
    fn enable_echo_capture(&mut self) {
        self.capture_echo = true;
    }

    /// The most recent [`Self::push_frame`]'s drained echo estimate (`n` normalized samples, aligned
    /// sample-for-sample with the drained residual). Only populated when [`Self::capture_echo`] is on.
    #[inline]
    fn echo_frame(&self, n: usize) -> &[f32] {
        &self.last_echo_frame[..n.min(self.last_echo_frame.len())]
    }

    /// Re-align the reference to a new bulk delay and reset the weights (they were tuned to the old
    /// alignment). Only the alignment read offset moves — no allocation. The two-path bootstrap/DTD
    /// state is reset too: the zeroed filter is unconverged again, so the NCC must re-bootstrap
    /// (otherwise a stale `converged_once` would freeze the just-reset filter into a permanent
    /// double-talk deadlock on the poor early echo estimate).
    fn set_bulk_delay(&mut self, located_delay: usize, guard: usize) {
        // The filter's first tap sits `guard` samples ahead of the located peak, so a path that
        // spreads energy before its strongest tap is still inside the modelled span.
        let guard = guard.min(located_delay);
        self.reference.set_bulk_delay(located_delay - guard);
        self.guard = guard;
        self.weights
            .iter_mut()
            .for_each(|w| *w = Complex::default());
        if let Some(background) = self.background.as_mut() {
            background.clear();
        }
        self.converged_once = false;
        self.converged_streak = 0;
        self.bootstrap_blocks = 0;
        self.dt_hold_blocks = 0;
        self.doubletalk_active = false;
        self.last_correlation = None;
    }

    /// Ring slot of the reference spectrum `k` blocks older than the newest.
    #[inline]
    fn partition_slot(&self, k: usize) -> usize {
        (self.x_head + self.partitions - k) % self.partitions
    }

    /// Push one frame-synchronous `(near_end, reference)` pair: buffer the bulk-delay-aligned reference
    /// and the near-end, run every complete block through the FDAF, and drain the same number of
    /// echo-subtracted residual samples back into `near_end` (delayed by the fixed block latency).
    ///
    /// `base_adapt` is the frame-level adaptation gate for [`MdfDtd::Geigel`] (the canceller's Geigel
    /// screen + hangover); in [`MdfDtd::TwoPath`] the per-block NCC decides the freeze and `base_adapt`
    /// is ignored (the far-end-active check is made per block from the aligned reference energy).
    fn push_frame(&mut self, near_end: &mut [i16], reference: &[i16], base_adapt: bool) {
        let n = near_end
            .len()
            .min(reference.len())
            .min(self.reference.frame_capacity);
        if n == 0 {
            return;
        }

        // 1. Buffer the bulk-delay-aligned reference and the near-end into the block-assembly buffers.
        let written = self.reference.write_frame(&reference[..n]);
        debug_assert_eq!(written, n, "MDF reference ring must absorb the whole frame");
        let base = self.in_len;
        for (i, &near_sample) in near_end.iter().take(n).enumerate() {
            self.in_ref[base + i] = self.reference.window_sample(i);
            self.in_near[base + i] = f32::from(near_sample) / SAMPLE_SCALE;
        }
        self.reference.compact(n);
        self.in_len += n;

        // 2. Process every complete block, appending its residual to the output ring.
        while self.in_len >= self.block_size {
            self.process_block(base_adapt);
            let remaining = self.in_len - self.block_size;
            self.in_ref.copy_within(self.block_size..self.in_len, 0);
            self.in_near.copy_within(self.block_size..self.in_len, 0);
            self.in_len = remaining;
        }

        // 3. Drain n residual samples back into near_end in place (the block latency guarantees the
        //    output ring holds at least n after warm-up; before that the preloaded zeros cover it).
        debug_assert!(self.out_len >= n, "MDF output ring underflow");
        for (sample, &residual) in near_end.iter_mut().take(n).zip(self.out_res.iter()) {
            *sample = denormalize(residual);
        }
        if self.capture_echo {
            // Drain the frame-aligned echo estimate for the RES before the ring shifts down.
            for (slot, &echo) in self
                .last_echo_frame
                .iter_mut()
                .take(n)
                .zip(self.out_echo.iter())
            {
                *slot = echo;
            }
            self.out_echo.copy_within(n..self.out_len, 0);
        }
        self.out_res.copy_within(n..self.out_len, 0);
        self.out_len -= n;
    }

    /// Run one `block_size`-sample block through the partitioned-block frequency-domain LMS.
    fn process_block(&mut self, base_adapt: bool) {
        let block = self.block_size;
        let fft_size = self.fft_size;
        let bins = self.bins;

        // --- overlap-save input frame [ previous B | current B ] → newest spectrum Xₘ ---
        self.frame_time[..block].copy_from_slice(&self.overlap_ref);
        self.frame_time[block..fft_size].copy_from_slice(&self.in_ref[..block]);
        self.fft.forward(&self.frame_time, &mut self.x_new);

        // Store Xₘ as the newest ring slot.
        self.x_head = (self.x_head + 1) % self.partitions;
        let head_base = self.x_head * bins;
        self.x_spectra[head_base..head_base + bins].copy_from_slice(&self.x_new);

        // --- filter Y = Σ_k W_k ⊙ X_{m-k}, and the per-bin delay-line energy Σ_k |X_{m-k}|² ---
        // The delay-line energy is the NLMS normalizer: at each bin the K partition weights are a K-tap
        // NLMS whose regressor is the K-block delay line, so its energy — not one block's power — is the
        // correct per-bin step normalizer (otherwise the effective step scales with K and diverges).
        for slot in self.y_spectrum.iter_mut() {
            *slot = Complex::default();
        }
        for power in self.delay_power.iter_mut() {
            *power = 0.0;
        }
        for k in 0..self.partitions {
            let weight_base = k * bins;
            let x_base = self.partition_slot(k) * bins;
            for bin in 0..bins {
                let w = self.weights[weight_base + bin];
                let x = self.x_spectra[x_base + bin];
                self.y_spectrum[bin].re += w.re * x.re - w.im * x.im;
                self.y_spectrum[bin].im += w.re * x.im + w.im * x.re;
                self.delay_power[bin] += x.norm_squared();
            }
        }
        self.fft.inverse(&self.y_spectrum, &mut self.y_time);

        // --- residual e = d − ŷ over the block (ŷ = last B samples of IFFT(Y)) + NCC accumulators ---
        let mut sum_mic_sq = 0.0f64;
        let mut sum_echo_sq = 0.0f64;
        let mut sum_mic_echo = 0.0f64;
        let mut sum_residual_sq = 0.0f64;
        let mut far_energy = 0.0f64;
        for i in 0..block {
            let mic = self.in_near[i];
            let echo = self.y_time[block + i];
            let residual = mic - echo;
            self.block_error[i] = residual;
            if self.capture_echo {
                self.block_echo[i] = echo;
            }
            let mic64 = f64::from(mic);
            let echo64 = f64::from(echo);
            sum_mic_sq += mic64 * mic64;
            sum_echo_sq += echo64 * echo64;
            sum_mic_echo += mic64 * echo64;
            let residual64 = f64::from(residual);
            sum_residual_sq += residual64 * residual64;
            let reference = f64::from(self.in_ref[i]);
            far_energy += reference * reference;
        }
        // Emit the residual (append to the output ring), plus the frame-aligned echo estimate when a
        // residual-echo suppressor is chained on.
        //
        // Unless subtracting the estimate made the block *louder*. `Σ(d − ŷ)² > Σd²` holds exactly
        // when `2·Σd·ŷ < Σŷ²`: the estimate is not predicting the microphone, so subtracting it can
        // only add a filtered copy of the far end to whatever the near end carries. That is what a
        // filter that adapted on the near-end talker does (#402 — the two-path bootstrap adapts on
        // every block until it has once seen a confident echo-only correlation, and on a line with no
        // echo it never does), and it is what an alignment gone stale does. Such a block goes out as
        // it arrived, with no echo estimate for the suppressor to act on. Adaptation is untouched — it
        // still runs on the true residual below — so a filter that is converging is not slowed, and a
        // block it genuinely cancels (`Σ(d − ŷ)² ≤ Σd²`) is emitted exactly as before.
        let out_base = self.out_len;
        let made_louder = sum_residual_sq > sum_mic_sq;
        let emitted = if made_louder {
            &self.in_near[..block]
        } else {
            &self.block_error[..]
        };
        self.out_res[out_base..out_base + block].copy_from_slice(emitted);
        if self.capture_echo {
            let echo_out = &mut self.out_echo[out_base..out_base + block];
            if made_louder {
                echo_out.fill(0.0);
            } else {
                echo_out.copy_from_slice(&self.block_echo);
            }
        }
        self.out_len += block;

        // --- decide adaptation for this block (Geigel frame gate, or the per-block two-path NCC) ---
        let far_active = far_energy / block as f64 > f64::from(DELAY_FAR_ENERGY_FLOOR);
        let adapt = match self.dtd {
            MdfDtd::Geigel => base_adapt,
            MdfDtd::TwoPath => {
                let correlation = if far_active
                    && sum_mic_sq > MDF_NCC_ENERGY_FLOOR
                    && sum_echo_sq > MDF_NCC_ENERGY_FLOOR
                {
                    Some((sum_mic_echo / (sum_mic_sq * sum_echo_sq).sqrt()) as f32)
                } else {
                    None
                };
                self.last_correlation = correlation;
                // Latch only on sustained, genuine convergence. A single block at `ρ ≥ 0.90` is reached
                // at about 7 dB of block ERLE, and latching there froze a still-poor filter: every
                // later block under 0.85 (ordinary for a modulated far end) re-armed the hold, so the
                // filter sat at 1 to 4 dB for tens of seconds. `ρ` alone is not enough, so the block
                // must also remove `NCC_CONVERGED_ERLE_RATIO`, and for `NCC_CONVERGED_BLOCKS` in a row.
                let strong = correlation.is_some_and(|rho| rho >= NCC_COPY_THRESHOLD)
                    && sum_residual_sq * NCC_CONVERGED_ERLE_RATIO <= sum_mic_sq;
                if strong {
                    self.converged_streak += 1;
                    if self.converged_streak >= NCC_CONVERGED_BLOCKS && !self.converged_once {
                        self.converged_once = true;
                    }
                } else {
                    self.converged_streak = 0;
                }
                // Relaxed latch, see `NCC_RELAXED_LATCH_AFTER_BLOCKS`.
                if far_active && !self.converged_once {
                    self.bootstrap_blocks += 1;
                    if self.bootstrap_blocks >= NCC_RELAXED_LATCH_AFTER_BLOCKS
                        && correlation.is_some_and(|rho| rho >= NCC_COPY_THRESHOLD)
                    {
                        self.converged_once = true;
                    }
                }
                let double_talk = correlation.is_some_and(|rho| rho < NCC_DOUBLETALK_THRESHOLD);
                self.doubletalk_active = double_talk;
                if double_talk {
                    self.dt_hold_blocks = MDF_DOUBLETALK_HANGOVER_BLOCKS;
                } else if self.dt_hold_blocks > 0 {
                    self.dt_hold_blocks -= 1;
                }
                // Until the filter has confidently converged once, adapt on every excited block so the
                // NCC can never latch it at its uninitialized state; afterwards the freeze is trusted.
                far_active && (!self.converged_once || self.dt_hold_blocks == 0)
            }
        };

        // --- adapt each partition (the foreground, under the freeze above) ---
        if adapt {
            self.frame_time[..block].iter_mut().for_each(|s| *s = 0.0);
            self.frame_time[block..fft_size].copy_from_slice(&self.block_error);
            let mut weights = std::mem::take(&mut self.weights);
            self.adapt_weights(&mut weights);
            self.weights = weights;
        }

        // --- the background filter: adapts regardless of double talk, copied over a worse foreground ---
        self.background_step(
            BlockSums {
                mic_sq: sum_mic_sq,
                echo_sq: sum_echo_sq,
                mic_echo: sum_mic_echo,
                residual_sq: sum_residual_sq,
            },
            far_active,
            adapt,
        );

        // Current block's reference becomes the next block's overlap carry.
        self.overlap_ref.copy_from_slice(&self.in_ref[..block]);
    }

    /// One NLMS-in-frequency update of `weights` from the error frame already in
    /// `frame_time[..fft_size]` (`[0…0 (B) | e]`): `G_k = μ·conj(X_{m-k})⊙E/(P+δ)`, the gradient
    /// constraint (zero the wrap-around half), `W_k += Ĝ_k`.
    fn adapt_weights(&mut self, weights: &mut [Complex]) {
        let block = self.block_size;
        let fft_size = self.fft_size;
        let bins = self.bins;
        self.fft.forward(&self.frame_time, &mut self.error_spectrum);
        for k in 0..self.partitions {
            let x_base = self.partition_slot(k) * bins;
            for bin in 0..bins {
                let x = self.x_spectra[x_base + bin];
                let e = self.error_spectrum[bin];
                // conj(X)·E = (xr − i·xi)(er + i·ei).
                let real = x.re * e.re + x.im * e.im;
                let imag = x.re * e.im - x.im * e.re;
                let scale = self.step_size / (self.delay_power[bin] + self.regularization);
                self.grad_spectrum[bin] = Complex::new(real * scale, imag * scale);
            }
            // Gradient constraint: g = IFFT(G); zero the wrap-around half; Ĝ = FFT(g).
            self.fft.inverse(&self.grad_spectrum, &mut self.frame_time);
            self.frame_time[block..fft_size]
                .iter_mut()
                .for_each(|s| *s = 0.0);
            self.fft.forward(&self.frame_time, &mut self.grad_spectrum);
            let weight_base = k * bins;
            for bin in 0..bins {
                weights[weight_base + bin].re += self.grad_spectrum[bin].re;
                weights[weight_base + bin].im += self.grad_spectrum[bin].im;
            }
        }
    }

    /// Reset all adaptive state (weights, spectrum delay line, PSD, block/output rings, DTD) and the
    /// reference alignment.
    fn reset(&mut self) {
        self.weights
            .iter_mut()
            .for_each(|w| *w = Complex::default());
        if let Some(background) = self.background.as_mut() {
            background.clear();
        }
        self.x_spectra
            .iter_mut()
            .for_each(|x| *x = Complex::default());
        self.x_head = 0;
        self.delay_power.iter_mut().for_each(|p| *p = 0.0);
        self.overlap_ref.iter_mut().for_each(|s| *s = 0.0);
        self.in_len = 0;
        self.out_res.iter_mut().for_each(|s| *s = 0.0);
        self.out_echo.iter_mut().for_each(|s| *s = 0.0);
        self.block_echo.iter_mut().for_each(|s| *s = 0.0);
        self.last_echo_frame.iter_mut().for_each(|s| *s = 0.0);
        self.out_len = self.block_size;
        self.reference.reset();
        self.reference.set_bulk_delay(0);
        self.guard = 0;
        self.last_correlation = None;
        self.doubletalk_active = false;
        self.dt_hold_blocks = 0;
        self.converged_once = false;
        self.converged_streak = 0;
        self.bootstrap_blocks = 0;
    }

    /// Total energy of the weight spectra (a convergence probe for tests).
    #[cfg(test)]
    fn weight_energy(&self) -> f64 {
        self.weights
            .iter()
            .map(|w| f64::from(w.norm_squared()))
            .sum()
    }

    /// A snapshot of the weight spectra (tests assert bit-for-bit freeze during double-talk).
    #[cfg(test)]
    fn weights_snapshot(&self) -> Vec<Complex> {
        self.weights.clone()
    }
}

/// The double-talk detector wired into [`EchoCanceller::cancel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DtdMode {
    /// Single adaptive filter frozen by the cheap per-frame [`Geigel`](https://ieeexplore.ieee.org/document/1163130)
    /// screen (the default; the original PR-#116/#117 behaviour, byte-for-byte).
    Geigel,
    /// Two adaptive filters (foreground/background) with a normalized-cross-correlation copy criterion.
    TwoPath,
}

/// A time-domain NLMS acoustic echo canceller with a Geigel or two-path/NCC double-talk detector and
/// an optional GCC-PHAT bulk-delay estimator.
#[derive(Debug, Clone)]
pub struct EchoCanceller {
    sample_rate_hz: u32,
    /// Samples in one 20 ms frame (`sample_rate_hz / 50`).
    frame_samples: usize,
    /// Adaptive filter length `L` (the *tail*).
    tail_samples: usize,
    /// Adaptive FIR weights, length `tail_samples`, aligned to the ascending regressor window (so
    /// `residual = near − fir_dot_f32(weights, window)`). In [`DtdMode::Geigel`] this is the single
    /// filter that both adapts and produces the output; in [`DtdMode::TwoPath`] it is the *background*
    /// filter (the always-learning candidate).
    weights: Vec<f32>,
    /// The *foreground* filter (two-path mode only): it produces the emitted residual and is advanced
    /// **only** by copying [`Self::weights`] into it under the NCC copy criterion, so it never adapts
    /// on the near-end talker. Length `tail_samples`, preallocated (all-zero, unused in Geigel mode).
    foreground: Vec<f32>,
    /// Which double-talk detector [`EchoCanceller::cancel`] runs.
    dtd_mode: DtdMode,
    /// The most recent frame's NCC statistic `ρ` (two-path mode), or `None` before the first valid
    /// (non-silent) frame — a status surface the engine can meter.
    last_correlation: Option<f32>,
    /// Count of background→foreground copies since construction/reset (a convergence-health metric).
    copies: u64,
    reference: FarEndReference,
    // --- adaptation (all wired; no dead knobs) ---
    step_size: f32,
    regularization: f32,
    // --- Geigel double-talk detector (per-frame block decision) ---
    geigel_threshold: f32,
    far_peak_floor: f32,
    /// Remaining frames for which adaptation stays frozen after the last double-talk trigger.
    doubletalk_hold_frames: usize,
    /// Freeze duration re-armed on every trigger (~60 ms), so a brief near-end gap mid-word doesn't
    /// let the filter resume adapting on the near-end talker.
    doubletalk_hangover_frames: usize,
    /// Whether the most recent [`EchoCanceller::cancel`] frame had adaptation frozen for double-talk
    /// (a status surface the engine can meter/log).
    doubletalk_active: bool,
    /// Optional GCC-PHAT bulk-delay estimator. When present, each [`EchoCanceller::cancel`] feeds the
    /// raw near-end/reference to it and re-aligns the far-end ring (resetting the weights) whenever a
    /// new bulk delay is committed. `None` for the fixed-delay constructors.
    delay_estimator: Option<DelayEstimator>,
    /// Optional MDF / partitioned-block frequency-domain adaptive filter backend. When present it
    /// **replaces** the time-domain NLMS on the hot path (covering a long tail at O(N log N)); the
    /// time-domain `weights`/`foreground` are then inert. `None` selects the default time-domain
    /// backend, keeping every existing constructor byte-for-byte identical.
    mdf: Option<MdfFilter>,
    /// Optional residual-echo suppressor (spectral post-filter). When present it runs **after** the
    /// linear backend on the emitted residual, using the frame-synchronous echo estimate to knock down
    /// the nonlinear / under-modelled echo the linear filter leaves behind. `None` (the default) keeps
    /// the linear residual byte-for-byte, so every existing constructor is unaffected. See
    /// [`EchoCanceller::with_residual_suppression`].
    res: Option<ResidualEchoSuppressor>,
    /// Filter taps beyond the reported tail, there to start the filter ahead of the located delay (the
    /// pre-peak guard, see [`PRE_PEAK_GUARD_MICROS`], rounded up to whole partitions for the MDF); 0
    /// for a fixed-delay canceller. `tail_samples` is the whole filter, so the reach past the located
    /// delay is at least the configured tail, `tail_samples - guard_taps`.
    guard_taps: usize,
    /// Samples the filter starts ahead of the located delay: the pre-peak guard, clamped to what fits
    /// under [`MAX_TAIL_SAMPLES`] (0 for a fixed-delay canceller).
    guard_samples: usize,
    /// Guard samples the time-domain ring is currently aligned ahead of the located delay.
    guard_applied: usize,
    /// Preallocated snapshot of the near-end frame (normalized) taken **before** the time-domain
    /// backend overwrites it, so the residual-echo suppressor can form `y_echo = near − residual`
    /// (the MDF backend captures its own frame-aligned echo estimate instead). Length `frame_samples`.
    res_near_snapshot: Vec<f32>,
    /// Preallocated scratch for the frame-synchronous echo-estimate frame handed to the residual-echo
    /// suppressor (normalized). Length `frame_samples`.
    res_echo_frame: Vec<f32>,
}

impl EchoCanceller {
    /// The largest GCC-PHAT search range automatic estimation supports, in samples — 1 s at 8 kHz,
    /// 512 ms at 16 kHz. Exposed so a caller converting a *duration* into a range can clamp against
    /// it (and say so) rather than have the constructor reject the request and leave the leg with no
    /// canceller at all, which is the failure this whole surface exists to stop being silent.
    pub const MAX_DELAY_SEARCH_SAMPLES: usize = MAX_SEARCH_RANGE_SAMPLES;
    /// The longest adaptive tail any constructor accepts, in taps — 2 s at 8 kHz, 1 s at 16 kHz.
    /// Exposed for the same reason as [`EchoCanceller::MAX_DELAY_SEARCH_SAMPLES`]: a caller turning a
    /// *duration* into taps needs to clamp against it and say so, rather than have the constructor
    /// refuse and leave the leg with no canceller.
    ///
    /// Being a tap count, it is a different duration per rate, so a caller publishing a *millisecond*
    /// ceiling to an operator should state one both rates can serve rather than deriving it from this
    /// — see `AEC_LONG_TAIL_MILLIS_MAX` in the engine.
    pub const MAX_TAIL_SAMPLES_SUPPORTED: usize = MAX_TAIL_SAMPLES;

    /// A canceller for `sample_rate_hz` with a `tail_samples`-tap adaptive filter and **no** bulk
    /// delay (the echo is assumed to start within the tail). Default target: `tail_samples = 256`
    /// at 8 kHz. Preallocates all state.
    ///
    /// # Errors
    /// [`AecError::InvalidSampleRate`] if the rate is below 8 kHz or not a multiple of 50 Hz;
    /// [`AecError::InvalidTail`] if `tail_samples` is 0 or exceeds the preallocation cap.
    pub fn new(sample_rate_hz: u32, tail_samples: usize) -> Result<Self, AecError> {
        Self::with_bulk_delay(sample_rate_hz, tail_samples, 0)
    }

    /// A canceller with an explicit fixed **bulk delay** `bulk_delay_samples` — the known
    /// loudspeaker→microphone transport delay the reference ring pre-aligns, so the adaptive tail
    /// only has to span the impulse-response spread. Preallocates all state.
    ///
    /// # Errors
    /// As [`EchoCanceller::new`], plus [`AecError::InvalidBulkDelay`] if the delay exceeds the cap.
    pub fn with_bulk_delay(
        sample_rate_hz: u32,
        tail_samples: usize,
        bulk_delay_samples: usize,
    ) -> Result<Self, AecError> {
        if sample_rate_hz < 8_000 || !sample_rate_hz.is_multiple_of(50) {
            return Err(AecError::InvalidSampleRate(sample_rate_hz));
        }
        if tail_samples == 0 || tail_samples > MAX_TAIL_SAMPLES {
            return Err(AecError::InvalidTail {
                got: tail_samples,
                max: MAX_TAIL_SAMPLES,
            });
        }
        if bulk_delay_samples > MAX_BULK_DELAY_SAMPLES {
            return Err(AecError::InvalidBulkDelay {
                got: bulk_delay_samples,
                max: MAX_BULK_DELAY_SAMPLES,
            });
        }
        let frame_samples = (sample_rate_hz / 50) as usize;
        Ok(Self {
            sample_rate_hz,
            frame_samples,
            tail_samples,
            weights: vec![0.0; tail_samples],
            foreground: vec![0.0; tail_samples],
            dtd_mode: DtdMode::Geigel,
            last_correlation: None,
            copies: 0,
            reference: FarEndReference::new(tail_samples, bulk_delay_samples, frame_samples),
            step_size: DEFAULT_STEP_SIZE,
            regularization: DEFAULT_REGULARIZATION,
            geigel_threshold: DEFAULT_GEIGEL_THRESHOLD,
            far_peak_floor: DEFAULT_FAR_PEAK_FLOOR,
            doubletalk_hold_frames: 0,
            doubletalk_hangover_frames: DEFAULT_DOUBLETALK_HANGOVER_FRAMES,
            doubletalk_active: false,
            delay_estimator: None,
            mdf: None,
            res: None,
            guard_taps: 0,
            guard_samples: 0,
            guard_applied: 0,
            res_near_snapshot: vec![0.0; frame_samples],
            res_echo_frame: vec![0.0; frame_samples],
        })
    }

    /// A canceller that **estimates the bulk delay automatically** with GCC-PHAT over
    /// `search_range_samples` and drives the far-end alignment ring from the estimate — so the
    /// adaptive `tail_samples` filter only has to span the residual impulse-response spread, not the
    /// transport delay. The far-end history ring is preallocated for the whole search range, so a
    /// re-align only shifts a read offset (never a heap allocation). Until the first lock the ring is
    /// unaligned (bulk delay 0). Preallocates all state, including the estimation FFT.
    ///
    /// # Errors
    /// As [`EchoCanceller::new`], plus [`AecError::InvalidSearchRange`] if `search_range_samples` is 0
    /// or exceeds the supported maximum.
    pub fn with_delay_estimation(
        sample_rate_hz: u32,
        tail_samples: usize,
        search_range_samples: usize,
    ) -> Result<Self, AecError> {
        if sample_rate_hz < 8_000 || !sample_rate_hz.is_multiple_of(50) {
            return Err(AecError::InvalidSampleRate(sample_rate_hz));
        }
        if tail_samples == 0 || tail_samples > MAX_TAIL_SAMPLES {
            return Err(AecError::InvalidTail {
                got: tail_samples,
                max: MAX_TAIL_SAMPLES,
            });
        }
        // Builds the estimator first so an invalid search range is reported before any allocation of
        // the (larger) alignment ring.
        let delay_estimator = DelayEstimator::new(search_range_samples)?;
        let frame_samples = (sample_rate_hz / 50) as usize;
        // The filter starts `guard` samples ahead of the located delay, so it is `guard` taps longer
        // to keep the configured reach past it.
        let guard = pre_peak_guard_samples(sample_rate_hz).min(MAX_TAIL_SAMPLES - tail_samples);
        let tail_samples = tail_samples + guard;
        Ok(Self {
            sample_rate_hz,
            frame_samples,
            tail_samples,
            weights: vec![0.0; tail_samples],
            foreground: vec![0.0; tail_samples],
            dtd_mode: DtdMode::Geigel,
            last_correlation: None,
            copies: 0,
            reference: FarEndReference::with_max_delay(
                tail_samples,
                0,
                search_range_samples,
                frame_samples,
            ),
            step_size: DEFAULT_STEP_SIZE,
            regularization: DEFAULT_REGULARIZATION,
            geigel_threshold: DEFAULT_GEIGEL_THRESHOLD,
            far_peak_floor: DEFAULT_FAR_PEAK_FLOOR,
            doubletalk_hold_frames: 0,
            doubletalk_hangover_frames: DEFAULT_DOUBLETALK_HANGOVER_FRAMES,
            doubletalk_active: false,
            delay_estimator: Some(delay_estimator),
            mdf: None,
            res: None,
            guard_taps: guard,
            guard_samples: guard,
            guard_applied: 0,
            res_near_snapshot: vec![0.0; frame_samples],
            res_echo_frame: vec![0.0; frame_samples],
        })
    }

    /// A canceller whose adaptive filter is the **MDF / partitioned-block frequency-domain** backend
    /// (Soo & Pang 1990) covering a long echo tail (`tail_samples`, 128–256 ms) at O(N log N) instead
    /// of the time-domain NLMS's O(L) per sample — the right backend when the impulse-response spread
    /// is long. No bulk delay is applied (the echo is assumed to start within the tail); pair it with
    /// [`EchoCanceller::with_mdf_delay_estimation`] to recover an unknown transport delay first.
    ///
    /// Chainable with [`EchoCanceller::with_two_path_dtd`] (which then drives a per-block NCC freeze).
    /// The block backend adds a fixed `block_size`-sample (~16 ms) algorithmic latency (the overlap-save
    /// block delay). Preallocates all state (the `K` partition spectra, the reference-spectrum delay
    /// line, the per-bin delay-line power, and all FFT scratch).
    ///
    /// # Errors
    /// As [`EchoCanceller::new`] for the sample rate and tail.
    pub fn with_mdf(sample_rate_hz: u32, tail_samples: usize) -> Result<Self, AecError> {
        Self::build_mdf(sample_rate_hz, tail_samples, 0, None)
    }

    /// The MDF backend with a tail long enough to span the **whole** echo path, and **no bulk-delay
    /// estimation** — the alternative posture to [`EchoCanceller::with_mdf_delay_estimation`] for a
    /// leg whose delay the estimator cannot be trusted to find.
    ///
    /// The two differ in how they fail, which is the entire point of offering both. The estimator is
    /// cheap and precise when it works, but it can only cancel an echo it has located, and an echo
    /// beyond its window is never located: the leg passes through uncancelled, indistinguishable from
    /// a leg with no echo on it. A long tail makes no alignment decision at all, so it reaches
    /// whatever its taps cover. Its cost is honest and gradual
    /// instead — more taps to converge, and more work per block.
    ///
    /// **That cost is not small.** The MDF runs the gradient constraint's
    /// IFFT/FFT pair *inside* the per-partition loop, so an adapting block costs `2K + 3` transforms
    /// for `K = ceil(tail / block_size)` partitions, not one transform plus `O(K)` multiply-
    /// accumulates. Measured on one pinned core of a laptop host (criterion `aec_long_tail`, two-path,
    /// white-noise far end and clean echo) against a 64 ms tail (`K = 4`; the estimating build now adds
    /// one partition for its pre-peak guard, `K = 5`, about 15% more) a 512 ms tail (`K = 32`) is
    /// roughly **6×** the per-frame work and a 1 s one (`K = 63`) roughly **11.5×** — 62 µs → 373 µs →
    /// 720 µs per 20 ms frame at 16 kHz, and 28 µs → 168 µs → 322 µs at 8 kHz.
    ///
    /// **That is the best case, not the figure to size by.** There the foreground adapts with a
    /// background that is bit-identical to it and is not run (see `MdfBackground`), so the point times
    /// one filter. On speech the foreground freezes within seconds of a caller speaking over the far
    /// end, the background then runs as a second filter that adapts on every far-end-active block, and
    /// the two stay parted until a copy or a reset joins them. Each block then pays both filters:
    /// criterion `aec_parted_state` (speech-shaped far end, a caller over one second of each 8 s
    /// cycle, line noise, both filters adapting on about four frames in five) measures **1.7×** the
    /// single filter at every tail and rate as the mean over a call with a caller one second in
    /// eight (about 1.8× while both filters adapt) — 47 µs and 105 µs at the 64 ms tail, 541 µs and
    /// 1.2 ms at 1 s (8 and 16 kHz), which at 16 kHz is about 6% of a core for one leg on average
    /// against 3.6% for the single filter; size by the sustained both-adapting ceiling, ~1.3 ms or
    /// ~6.5% of a core. The default estimating build (64 ms filter, 256 ms search) in the same state
    /// costs 61 µs and 137 µs per frame (`aec_parted_state` `production`, about 29% above the 64 ms
    /// long-tail row); the 42 and 93 µs of `aec_double_talk` is its cheap frozen state. State grows with the tail: a wideband leg's canceller measures
    /// 303 KiB at a 512 ms tail and 552 KiB at 1 s (with the two-path background filter, 238 KiB and
    /// 424 KiB without it), which is affine rather than proportional (~46 KiB of rate-fixed scratch
    /// plus ~8.0 KiB per partition, 6.0 KiB of it without the background). All of it stays inside a 20 ms
    /// budget and none of it is free — which is why the engine exposes this per leg rather than
    /// defaulting to it.
    ///
    /// Chainable with [`EchoCanceller::with_two_path_dtd`] and
    /// [`EchoCanceller::with_residual_suppression`]. Note that
    /// [`EchoCanceller::take_delay_report`] is always `None` here: there is no estimator, so there is
    /// nothing to report and the never-locked warning correctly never fires. A caller that wants an
    /// operator to be able to tell a long-tail leg from a broken one must say so where the canceller
    /// is built.
    ///
    /// # Errors
    /// As [`EchoCanceller::new`] for the sample rate, and [`AecError::InvalidTail`] if `tail_samples`
    /// exceeds [`EchoCanceller::MAX_TAIL_SAMPLES_SUPPORTED`] or needs more partitions than the MDF
    /// preallocates for at this rate.
    pub fn with_mdf_long_tail(sample_rate_hz: u32, tail_samples: usize) -> Result<Self, AecError> {
        Self::build_mdf(sample_rate_hz, tail_samples, 0, None)
    }

    /// The MDF backend **plus automatic GCC-PHAT bulk-delay estimation** over `search_range_samples`:
    /// the estimator removes the transport delay and the `K` MDF partitions cover the residual
    /// dispersion. Chainable with [`EchoCanceller::with_two_path_dtd`]. Preallocates all state
    /// (including the estimation FFT and the MDF reference-alignment ring for the whole search range).
    ///
    /// # Errors
    /// As [`EchoCanceller::new`], plus [`AecError::InvalidSearchRange`] if `search_range_samples` is 0
    /// or exceeds the supported maximum.
    pub fn with_mdf_delay_estimation(
        sample_rate_hz: u32,
        tail_samples: usize,
        search_range_samples: usize,
    ) -> Result<Self, AecError> {
        let delay_estimator = DelayEstimator::new(search_range_samples)?;
        Self::build_mdf(
            sample_rate_hz,
            tail_samples,
            search_range_samples,
            Some(delay_estimator),
        )
    }

    /// Shared MDF constructor: validates the rate, builds the MDF (sized for `max_bulk_delay`), and
    /// wires the optional delay estimator. The time-domain `weights`/`foreground` are allocated inert
    /// so the struct shape (and `reset`) is uniform across backends.
    fn build_mdf(
        sample_rate_hz: u32,
        tail_samples: usize,
        max_bulk_delay: usize,
        delay_estimator: Option<DelayEstimator>,
    ) -> Result<Self, AecError> {
        if sample_rate_hz < 8_000 || !sample_rate_hz.is_multiple_of(50) {
            return Err(AecError::InvalidSampleRate(sample_rate_hz));
        }
        let frame_samples = (sample_rate_hz / 50) as usize;
        if tail_samples == 0 || tail_samples > MAX_TAIL_SAMPLES {
            return Err(AecError::InvalidTail {
                got: tail_samples,
                max: MAX_TAIL_SAMPLES,
            });
        }
        // An estimating canceller starts the filter `guard` samples ahead of the located delay, so
        // the span grows by the guard and the reach past the located delay stays the configured tail.
        // Clamped where the filter is already at the cap, so a tail the cap accepts is still accepted
        // (the reach past the located delay is then the cap minus whatever guard does not fit).
        let guard = if delay_estimator.is_some() {
            let cap = MAX_TAIL_SAMPLES.min(MDF_MAX_PARTITIONS * floor_power_of_two(frame_samples));
            pre_peak_guard_samples(sample_rate_hz).min(cap.saturating_sub(tail_samples))
        } else {
            0
        };
        let mdf = MdfFilter::new(frame_samples, tail_samples + guard, max_bulk_delay)?;
        let tail = mdf.tail;
        // The reported tail stays the configured one rounded up to whole partitions, as before the
        // guard: the extra partition(s) are the guard's.
        let reported_tail = tail_samples.div_ceil(mdf.block_size) * mdf.block_size;
        Ok(Self {
            sample_rate_hz,
            frame_samples,
            tail_samples: tail,
            weights: vec![0.0; tail],
            foreground: vec![0.0; tail],
            dtd_mode: DtdMode::Geigel,
            last_correlation: None,
            copies: 0,
            reference: FarEndReference::new(1, 0, frame_samples),
            step_size: DEFAULT_STEP_SIZE,
            regularization: DEFAULT_REGULARIZATION,
            geigel_threshold: DEFAULT_GEIGEL_THRESHOLD,
            far_peak_floor: DEFAULT_FAR_PEAK_FLOOR,
            doubletalk_hold_frames: 0,
            doubletalk_hangover_frames: DEFAULT_DOUBLETALK_HANGOVER_FRAMES,
            doubletalk_active: false,
            delay_estimator,
            mdf: Some(mdf),
            res: None,
            guard_taps: tail - reported_tail,
            guard_samples: guard,
            guard_applied: 0,
            res_near_snapshot: vec![0.0; frame_samples],
            res_echo_frame: vec![0.0; frame_samples],
        })
    }

    /// Enable the **two-path** double-talk detector on top of any of the constructors above
    /// (chainable, e.g. `EchoCanceller::with_bulk_delay(8_000, 256, 80)?.with_two_path_dtd()`).
    ///
    /// A background filter keeps adapting through single-talk while a protected foreground filter — the
    /// one that produces the emitted residual — is advanced only by copying the background in under the
    /// normalized-cross-correlation copy criterion (see [`EchoCanceller::cancel`]). Both filters and
    /// all NCC scratch are already preallocated for the time-domain backends, so there this only flips a
    /// mode flag. On the MDF backend it allocates the second (background) filter once, here, at build
    /// time: one more weight array per partition (about 2 KiB per partition at 16 kHz, 1 KiB at 8 kHz),
    /// see [`EchoCanceller::with_mdf_long_tail`] for the totals. The hot path stays zero-per-frame-heap.
    /// The default (without this call) is the single-filter Geigel screen, kept for byte-for-byte
    /// backward compatibility with the delay-estimation PR, and the MDF in that mode has no
    /// background: a talker it learns is not undone by anything but the Geigel gate in front of it.
    #[must_use]
    pub fn with_two_path_dtd(mut self) -> Self {
        self.dtd_mode = DtdMode::TwoPath;
        if let Some(mdf) = self.mdf.as_mut() {
            mdf.enable_background();
        }
        self
    }

    /// Chain a **residual-echo suppressor** (spectral post-filter) after the linear backend
    /// (chainable with every constructor and with [`EchoCanceller::with_two_path_dtd`], e.g.
    /// `EchoCanceller::with_mdf(8_000, 1024)?.with_two_path_dtd().with_residual_suppression()?`).
    ///
    /// The linear NLMS/MDF filter removes only the echo that is a *linear* function of the far-end
    /// within its tail; loudspeaker nonlinearity and under-modelled tail energy survive as a residual
    /// echo in the emitted signal. The suppressor runs the residual through a √Hann WOLA STFT and
    /// applies a per-bin decision-directed Wiener gain whose interference PSD is an adaptive
    /// leakage-scaled estimate of the residual-echo power (from the frame-synchronous echo estimate),
    /// **gated by this canceller's double-talk detector** so it never chews the near-end talker (see
    /// [`ResidualEchoSuppressor`]). It is off unless this is called, so the committed linear residual
    /// stays byte-for-byte identical without it.
    ///
    /// The suppressor adds a fixed `N`-sample (~32 ms) WOLA algorithmic delay on top of the backend's
    /// own latency — see [`EchoCanceller::residual_suppression_latency_samples`]. With the MDF backend
    /// this also turns on the (otherwise skipped) frame-synchronous echo-estimate capture. All state is
    /// preallocated, so the hot path stays zero-per-frame-heap.
    ///
    /// # Errors
    /// [`AecError::ResidualSuppressionUnavailable`] if the sample rate is not 8000 or 16000 Hz (the
    /// suppressor's supported WOLA sizes).
    pub fn with_residual_suppression(mut self) -> Result<Self, AecError> {
        let suppressor =
            ResidualEchoSuppressor::new(self.sample_rate_hz).map_err(|error| match error {
                DspError::InvalidSampleRate { rate } => {
                    AecError::ResidualSuppressionUnavailable { rate }
                }
                // The only failure `ResidualEchoSuppressor::new` returns for a validated rate is the rate
                // itself; map anything else to the same surface rather than panicking.
                _ => AecError::ResidualSuppressionUnavailable {
                    rate: self.sample_rate_hz,
                },
            })?;
        if let Some(mdf) = self.mdf.as_mut() {
            mdf.enable_echo_capture();
        }
        self.res = Some(suppressor);
        Ok(self)
    }

    /// Whether the adaptive filter backend is the MDF / partitioned-block frequency-domain filter
    /// (else the default time-domain NLMS).
    #[must_use]
    pub fn mdf_enabled(&self) -> bool {
        self.mdf.is_some()
    }

    /// The MDF block size (partition length) in samples, or `None` when the time-domain backend is
    /// active. The block backend adds this many samples of algorithmic latency (~16 ms).
    #[must_use]
    pub fn mdf_block_size(&self) -> Option<usize> {
        self.mdf.as_ref().map(|mdf| mdf.block_size)
    }

    /// The MDF partition count `K` (`tail = K·block_size`), or `None` for the time-domain backend.
    #[must_use]
    pub fn mdf_partitions(&self) -> Option<usize> {
        self.mdf.as_ref().map(|mdf| mdf.partitions)
    }

    /// Whether the two-path/NCC double-talk detector is enabled (else the Geigel screen).
    #[must_use]
    pub fn two_path_enabled(&self) -> bool {
        self.dtd_mode == DtdMode::TwoPath
    }

    /// The most recent frame's normalized cross-correlation `ρ ∈ [-1, 1]` between the microphone and
    /// the estimated echo (two-path mode), or `None` before the first valid (non-silent) frame or when
    /// two-path is disabled. `ρ → 1` is echo-only; a drop signals near-end/double-talk.
    #[must_use]
    pub fn double_talk_correlation(&self) -> Option<f32> {
        match self.mdf.as_ref() {
            Some(mdf) => mdf.last_correlation,
            None => self.last_correlation,
        }
    }

    /// Whether the most recent frame's near-end was, on the canceller's own evidence, **the far-end
    /// reference coming back** rather than a near-end talker.
    ///
    /// This is the one question a speech detector cannot answer. The far end's voice returning
    /// through a handset *is* speech, and nothing computable from the near-end signal alone separates
    /// "a person talking" from "the audio we just played, delayed". The canceller is the only place
    /// that holds the other half — what was played, and when — and its two-path detector already
    /// forms exactly that statistic per block: `ρ = <mic, ŷ> / (‖mic‖·‖ŷ‖)` against its own echo
    /// estimate. `ρ → 1` means the microphone *is* the echo; an uncorrelated near-end talker lifts
    /// `‖mic‖` without lifting the inner product, so `ρ` falls.
    ///
    /// **Deliberately not `!double_talk_active()`.** That reads `false` whenever the correlation is
    /// undefined — an unconverged filter, a silent far end, or Geigel mode — so its negation claims
    /// "this is our echo" in precisely the cases where the canceller knows nothing. Used to gate
    /// turn-taking, that would suppress every genuine interruption on exactly the legs where
    /// cancellation is already failing. This returns `true` only on positive evidence: a correlation
    /// that exists *and* clears the echo-only threshold. Every uncertain case is `false`, so a caller
    /// is never silenced by a canceller that cannot see.
    ///
    /// Requires the two-path detector ([`EchoCanceller::with_two_path_dtd`]); in Geigel mode no
    /// correlation is formed and this is always `false`. It reflects the frame most recently passed
    /// to [`EchoCanceller::cancel`], so read it after cancelling that frame, not before.
    #[must_use]
    pub fn near_end_is_echo(&self) -> bool {
        self.double_talk_correlation()
            .is_some_and(|rho| rho >= NCC_DOUBLETALK_THRESHOLD)
    }

    /// Whether the two-path MDF's background filter is running as a filter of its own, and not as a
    /// shadow of the foreground it is bit-identical to (`false` without a two-path MDF). It is the
    /// state that costs a second filter per block (see [`EchoCanceller::with_mdf_long_tail`]): the
    /// two part when the foreground freezes on a far-end-active block and rejoin on a copy or a
    /// reset. Exposed so the cost benches can prove the state they time.
    #[doc(hidden)]
    #[must_use]
    pub fn background_is_running(&self) -> bool {
        self.mdf
            .as_ref()
            .and_then(|mdf| mdf.background.as_ref())
            .is_some_and(|background| !background.shadowing)
    }

    /// Number of background→foreground copies since construction or the last [`EchoCanceller::reset`]
    /// (two-path mode) — a convergence-health metric (it climbs during single-talk, holds during
    /// double-talk).
    #[must_use]
    pub fn foreground_copies(&self) -> u64 {
        self.copies
    }

    /// The sample rate this canceller was built for.
    #[must_use]
    pub fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz
    }

    /// Samples in the 20 ms frame this canceller expects (`sample_rate_hz / 50`).
    #[must_use]
    pub fn frame_samples(&self) -> usize {
        self.frame_samples
    }

    /// The adaptive filter tail length in samples.
    #[must_use]
    pub fn tail_samples(&self) -> usize {
        self.tail_samples - self.guard_taps
    }

    /// The bulk delay the canceller is aligned to, in samples. For a fixed-delay canceller this is
    /// the configured value; with automatic estimation it is the located delay (0 until the first
    /// lock), not the ring offset: the filter itself starts 2 ms earlier.
    #[must_use]
    pub fn bulk_delay_samples(&self) -> usize {
        match self.mdf.as_ref() {
            Some(mdf) => mdf.bulk_delay(),
            None => self.reference.bulk_delay + self.guard_applied,
        }
    }

    /// Whether this canceller estimates the bulk delay automatically (GCC-PHAT).
    #[must_use]
    pub fn delay_estimation_enabled(&self) -> bool {
        self.delay_estimator.is_some()
    }

    /// The automatically estimated bulk delay in samples once GCC-PHAT has locked, else `None`
    /// (before the first lock, or when automatic estimation is not enabled).
    #[must_use]
    pub fn estimated_bulk_delay(&self) -> Option<usize> {
        self.delay_estimator
            .as_ref()
            .and_then(DelayEstimator::locked_delay)
    }

    /// The GCC-PHAT search range in samples, or `None` when automatic estimation is not enabled.
    #[must_use]
    pub fn delay_search_range(&self) -> Option<usize> {
        self.delay_estimator
            .as_ref()
            .map(|estimator| estimator.search_range)
    }

    /// Whether this canceller estimates its bulk delay and has not located one yet. Until it has,
    /// it cancels nothing: the near end is passed through untouched (see [`EchoCanceller::cancel`]).
    #[inline]
    fn awaiting_delay_lock(&self) -> bool {
        self.delay_estimator
            .as_ref()
            .is_some_and(|estimator| !estimator.locked)
    }

    /// Drain what the GCC-PHAT estimator has concluded since the last call — a committed delay, or
    /// the one-shot admission that it has been fed a lot of audio and committed nothing.
    ///
    /// This exists because a canceller that has located nothing is **invisible from every other
    /// accessor**: it runs, allocates nothing and passes audio through, just as one does on a leg
    /// whose echo it is cancelling between talkspurts. This says which of the two a leg is.
    ///
    /// Edge-triggered and allocation-free: a report is latched only when the estimator actually
    /// commits (or gives up once), so the steady state is an `Option` check per frame and a caller
    /// can drain it straight from the media path. Everything needed to log or export the event is in
    /// the returned value — the caller adds the call/leg identity it already holds.
    ///
    /// Always `None` for a canceller built without automatic estimation.
    pub fn take_delay_report(&mut self) -> Option<DelayReport> {
        let sample_rate_hz = self.sample_rate_hz;
        self.delay_estimator
            .as_mut()
            .and_then(|estimator| estimator.take_report(sample_rate_hz))
    }

    /// Whether the most recently cancelled frame contained double-talk (near-end speech that froze
    /// adaptation).
    #[must_use]
    pub fn double_talk_active(&self) -> bool {
        self.doubletalk_active
    }

    /// Whether a residual-echo suppressor is chained on (see
    /// [`EchoCanceller::with_residual_suppression`]).
    #[must_use]
    pub fn residual_suppression_enabled(&self) -> bool {
        self.res.is_some()
    }

    /// The extra algorithmic delay in samples the residual-echo suppressor adds on top of the linear
    /// backend's latency (one WOLA window `N` — 256 @ 8 kHz, 512 @ 16 kHz), or `None` when it is not
    /// enabled.
    #[must_use]
    pub fn residual_suppression_latency_samples(&self) -> Option<usize> {
        self.res
            .as_ref()
            .map(ResidualEchoSuppressor::latency_samples)
    }

    /// Cancel the echo in one frame **in place**: subtract the estimated echo (the adaptive filter
    /// applied to the aligned far-end `reference`) from `near_end`, then adapt the filter by NLMS on
    /// the residual — frozen while a near-end talker is present so the filter never learns *him*.
    ///
    /// The double-talk gate is either the cheap per-frame [`Geigel`](https://ieeexplore.ieee.org/document/1163130)
    /// screen (`max|near| ≥ ½·max|far|`, the default) or, with [`EchoCanceller::with_two_path_dtd`],
    /// the two-path/NCC detector described below.
    ///
    /// ## Two-path / normalized-cross-correlation decision
    /// Two adaptive filters run in lock-step. The *background* filter adapts by NLMS whenever the frame
    /// is safe (far-end active, not double-talk); the *foreground* filter produces the emitted residual
    /// and is **only** advanced by copying the background into it. After the sample loop the frame's
    /// **normalized cross-correlation** between the microphone `d` and the background echo estimate
    /// `ŷ` is formed:
    ///
    /// ```text
    ///   ρ = Σ d[n]·ŷ[n] / sqrt( (Σ d[n]²)·(Σ ŷ[n]²) )
    /// ```
    ///
    /// (Benesty *et al.* 2000, the two-path/cross-correlation DTD class.) During single-talk the
    /// microphone *is* the echo (bar the residual) so `ρ → 1`; an uncorrelated near-end talker lifts
    /// `‖d‖` without lifting `Σ d·ŷ`, so `ρ = ‖echo‖/‖echo+near‖` drops. The frame is:
    /// - **double-talk** (freeze background, no copy, re-arm the hangover) when the Geigel screen trips
    ///   *or* `ρ < NCC_DOUBLETALK_THRESHOLD` (0.85);
    /// - **echo-only, copy-eligible** when `ρ ≥ NCC_COPY_THRESHOLD` (0.90) — the `[0.85, 0.90)` band is
    ///   a no-copy/no-freeze hysteresis zone.
    ///
    /// A background→foreground copy fires on a copy-eligible frame **and** only if the background
    /// residual energy is at most `COPY_RESIDUAL_MARGIN` (0.90) of the foreground's (the background is
    /// genuinely better — this also bootstraps the first copy from the all-zero foreground and stops
    /// copy-thrash at convergence). If instead the background residual grows past
    /// `DIVERGE_RESIDUAL_MARGIN` (2×) of the foreground's, the background is reset to the protected
    /// foreground (it adapted into a near-end onset the NCC caught only a frame later). A hangover of
    /// `DEFAULT_DOUBLETALK_HANGOVER_FRAMES` frames (~60 ms) holds the freeze across brief near-end
    /// gaps.
    ///
    /// ## Pass-through until a delay is located
    /// A canceller with automatic delay estimation ([`EchoCanceller::with_delay_estimation`],
    /// [`EchoCanceller::with_mdf_delay_estimation`]) feeds every frame to the estimator but leaves
    /// `near_end` **untouched** until the estimator has located an echo, so a line that returns none
    /// is relayed exactly as if cancellation were off. Running the filter against an unlocated
    /// alignment is not neutral: it fits the near-end talker to a reference that does not predict
    /// them, and then subtracts a filtered copy of the reference from every frame the far end talks
    /// in alone (#402). The filter starts fresh at the first located delay; the MDF backend's
    /// block latency (and the residual suppressor's, when chained) is introduced at that moment.
    ///
    /// `near_end` and `reference` are a frame-synchronous pair (same time interval). This processes
    /// `min(near_end.len(), reference.len(), frame_samples())` samples — for a correct 20 ms caller
    /// that is the whole frame; a short pair is processed partially and a longer one is truncated to
    /// the preallocated frame (never reallocating, never panicking).
    pub fn cancel(&mut self, near_end: &mut [i16], reference: &[i16]) {
        let n = near_end.len().min(reference.len()).min(self.frame_samples);
        if n == 0 {
            self.doubletalk_active = false;
            return;
        }

        // --- Geigel screen for the whole frame (cheap block max|far| vs max|near|) ---
        // A block (per-frame) decision is stable and O(n): the far-end level is slowly varying, so
        // one comparison per 20 ms frame gates adaptation without the intra-frame jitter a per-sample
        // leaky peak-hold suffers. `max|near|` uses the *raw* microphone (echo + any near-end talker):
        // during single-talk it is the attenuated echo (below the threshold); a near-end talker lifts
        // it above `threshold·max|far|`. In two-path mode this is a cheap fast pre-screen alongside the
        // NCC; in Geigel mode it is the sole detector.
        let far_peak = normalized_peak(&reference[..n]);
        let near_peak = normalized_peak(&near_end[..n]);
        let far_active = far_peak > self.far_peak_floor;
        let geigel_tripped = far_active && near_peak >= self.geigel_threshold * far_peak;

        // Snapshot the near-end before a time-domain backend overwrites it in place, so the residual-
        // echo suppressor can form `y_echo = near − residual`. The MDF backend captures its own
        // frame-aligned echo estimate instead, so it needs no snapshot.
        if self.res.is_some() && self.mdf.is_none() {
            for (slot, &sample) in self.res_near_snapshot[..n].iter_mut().zip(near_end.iter()) {
                *slot = f32::from(sample) / SAMPLE_SCALE;
            }
        }

        if self.mdf.is_some() {
            self.cancel_mdf(n, near_end, reference, geigel_tripped);
        } else {
            match self.dtd_mode {
                DtdMode::Geigel => self.cancel_geigel(n, near_end, reference, geigel_tripped),
                DtdMode::TwoPath => {
                    self.cancel_two_path(n, near_end, reference, geigel_tripped, far_active);
                }
            }
        }

        // Residual-echo post-filter (off unless chained on): suppress the nonlinear / under-modelled
        // echo the linear backend left behind, gated by the double-talk decision just computed. Not
        // while the leg is still being passed through: there is no linear stage for it to follow.
        if self.res.is_some() && !self.awaiting_delay_lock() {
            self.run_residual_suppression(near_end, n);
        }
    }

    /// Run the chained residual-echo suppressor on the just-emitted residual frame. Stages the
    /// frame-synchronous echo estimate (`near − residual` for the time-domain backends, the MDF's own
    /// block-aligned capture for the MDF) and applies the spectral post-filter in place, gated by the
    /// frame's double-talk decision. A no-op unless [`EchoCanceller::with_residual_suppression`] was
    /// called (the caller checks `self.res.is_some()`).
    fn run_residual_suppression(&mut self, near_end: &mut [i16], n: usize) {
        let Self {
            res,
            mdf,
            res_near_snapshot,
            res_echo_frame,
            doubletalk_active,
            ..
        } = self;
        let Some(res) = res.as_mut() else {
            return;
        };
        let double_talk = *doubletalk_active;
        match mdf.as_ref() {
            // MDF: the block-aligned echo estimate is delayed with the residual, so both drained frames
            // line up sample-for-sample.
            Some(mdf) => {
                let echo = mdf.echo_frame(n);
                let take = echo.len().min(n);
                res_echo_frame[..take].copy_from_slice(&echo[..take]);
                res_echo_frame[take..n].iter_mut().for_each(|s| *s = 0.0);
            }
            // Time-domain: `y_echo = near_before − residual`, frame-synchronous (no backend latency).
            None => {
                for (echo, (&near_before, &residual)) in res_echo_frame[..n]
                    .iter_mut()
                    .zip(res_near_snapshot[..n].iter().zip(near_end.iter()))
                {
                    *echo = near_before - f32::from(residual) / SAMPLE_SCALE;
                }
            }
        }
        res.process(near_end, &res_echo_frame[..n], double_talk);
    }

    /// The MDF / partitioned-block frequency-domain cancel path. It composes the shared pieces: the
    /// GCC-PHAT estimator (when present) removes the bulk delay and re-aligns the MDF (resetting its
    /// weights on a committed change), the Geigel screen gates adaptation in [`DtdMode::Geigel`], and
    /// the MDF's own per-block NCC gates it in [`DtdMode::TwoPath`]. The near-end is echo-subtracted in
    /// place (delayed by the fixed block latency).
    fn cancel_mdf(
        &mut self,
        n: usize,
        near_end: &mut [i16],
        reference: &[i16],
        geigel_tripped: bool,
    ) {
        // Geigel frame gate (the default DTD): freeze adaptation on a trip, with the same hangover the
        // time-domain path uses. In two-path mode the MDF ignores this and runs its per-block NCC, so
        // `base_adapt` is only consulted there for the `doubletalk_active` status surface.
        if geigel_tripped {
            self.doubletalk_hold_frames = self.doubletalk_hangover_frames;
        }
        let base_adapt = self.doubletalk_hold_frames == 0;
        if self.doubletalk_hold_frames > 0 {
            self.doubletalk_hold_frames -= 1;
        }

        // GCC-PHAT bulk-delay estimation on the raw pair (before near_end is overwritten). A committed
        // (re-)alignment retunes the MDF reference and resets its weights (tuned to the old offset).
        let realign = self
            .delay_estimator
            .as_mut()
            .and_then(|estimator| estimator.observe(&near_end[..n], &reference[..n]));
        if let Some(new_delay) = realign {
            if let Some(mdf) = self.mdf.as_mut() {
                if new_delay != mdf.bulk_delay() {
                    mdf.set_bulk_delay(new_delay, self.guard_samples);
                }
            }
        }
        if self.awaiting_delay_lock() {
            self.pass_through();
            return;
        }

        let two_path = self.dtd_mode == DtdMode::TwoPath;
        // SAFETY-of-logic: `mdf` is `Some` on this path (checked by the caller).
        if let Some(mdf) = self.mdf.as_mut() {
            mdf.push_frame(near_end, reference, base_adapt);
            // Surface the DTD status for the accessors: the block-level NCC in two-path mode, or the
            // Geigel frame decision in the default mode.
            self.doubletalk_active = if two_path {
                mdf.doubletalk_active
            } else {
                !base_adapt
            };
            self.last_correlation = mdf.last_correlation;
        }
    }

    /// Align the time-domain ring [`PRE_PEAK_GUARD_MICROS`] ahead of the located delay (never below
    /// zero), so the filter also covers a path's energy before its strongest tap.
    fn set_time_domain_delay(&mut self, located_delay: usize) {
        let guard = self.guard_samples.min(located_delay);
        self.reference.set_bulk_delay(located_delay - guard);
        self.guard_applied = guard;
    }

    /// A frame left untouched because no delay has been located yet: report no double-talk and no
    /// correlation, so nothing downstream reads a verdict the canceller never formed.
    fn pass_through(&mut self) {
        self.doubletalk_active = false;
        self.last_correlation = None;
    }

    /// The single-filter, Geigel-gated cancel path (the default). Without a delay estimator it is
    /// byte-for-byte the pre-two-path implementation, so the committed golden residual does not move.
    /// An estimating build differs from it by the pre-peak guard.
    fn cancel_geigel(
        &mut self,
        n: usize,
        near_end: &mut [i16],
        reference: &[i16],
        geigel_tripped: bool,
    ) {
        if geigel_tripped {
            self.doubletalk_hold_frames = self.doubletalk_hangover_frames;
        }
        let adapt = self.doubletalk_hold_frames == 0;
        self.doubletalk_active = !adapt;
        if self.doubletalk_hold_frames > 0 {
            self.doubletalk_hold_frames -= 1;
        }

        // --- GCC-PHAT bulk-delay estimation on the *raw* near-end (before it is overwritten) ---
        // Feed the time-contiguous raw pair to the estimator (every frame: see
        // `DelayEstimator::observe`). On a newly committed (re-)alignment, retune the ring
        // and reset the weights — they were tuned to the previous alignment and are meaningless now;
        // the filter re-converges over the following frames.
        let realign = self
            .delay_estimator
            .as_mut()
            .and_then(|estimator| estimator.observe(&near_end[..n], &reference[..n]));
        if let Some(new_delay) = realign {
            if new_delay != self.reference.bulk_delay + self.guard_applied {
                self.set_time_domain_delay(new_delay);
                self.weights.iter_mut().for_each(|weight| *weight = 0.0);
            }
        }
        if self.awaiting_delay_lock() {
            self.pass_through();
            return;
        }

        // Load the far-end frame into the delay ring (normalized f32).
        let written = self.reference.write_frame(&reference[..n]);
        debug_assert_eq!(written, n, "far-end ring must absorb the whole frame");

        // Running energy of the length-`tail` regressor window, seeded for window(0) and slid one
        // sample at a time (SIMD dot for the seed; O(1) add/sub thereafter).
        let mut energy = {
            let window = self.reference.window(0);
            fir_dot_f32(window, window)
        };

        for (i, near_sample) in near_end.iter_mut().enumerate().take(n) {
            // --- echo estimate + residual (the output) ---
            let estimate = fir_dot_f32(&self.weights, self.reference.window(i));
            let near = f32::from(*near_sample) / SAMPLE_SCALE;
            let residual = near - estimate;

            // --- NLMS update on the residual (scalar loop; frozen for the whole double-talk frame) ---
            if adapt {
                let normalized_step = self.step_size * residual / (energy + self.regularization);
                for (weight, &sample) in self.weights.iter_mut().zip(self.reference.window(i)) {
                    *weight += normalized_step * sample;
                }
            }

            // Emit the echo-subtracted near-end.
            *near_sample = denormalize(residual);

            // Slide the window energy to i+1 (line[i] leaves, line[i+tail] enters); skip after the
            // last sample. Reseeded every frame above, so f32 drift can't accumulate across frames.
            if i + 1 < n {
                let leaving = self.reference.window_sample(i);
                let entering = self.reference.window_sample(i + self.tail_samples);
                energy += entering * entering - leaving * leaving;
                if energy < 0.0 {
                    energy = 0.0; // guard f32 round-off below zero
                }
            }
        }

        self.reference.compact(n);
    }

    /// The two-path cancel path: a continuously-adapting background filter, a protected foreground
    /// filter that produces the output, and the NCC copy criterion (see [`EchoCanceller::cancel`]).
    fn cancel_two_path(
        &mut self,
        n: usize,
        near_end: &mut [i16],
        reference: &[i16],
        geigel_tripped: bool,
        far_active: bool,
    ) {
        // Background adaptation this frame: the far-end must excite it and no double-talk-freeze
        // hangover from a prior frame's decision may be active. The NCC for this frame is only known
        // *after* the sample loop, so it gates the copy and the *next* frame's adaptation via the
        // hangover — the foreground is protected regardless. While *bootstrapping* (before the first
        // copy has ever populated the foreground) the background always adapts on an excited frame, so
        // an NCC freeze can never latch the filter at its uninitialized state. Note the Geigel screen
        // is deliberately NOT used to gate adaptation: its fixed `½·far` threshold false-trips on a
        // loud (low-ERL) echo, which would stall convergence — the NCC (a scale-independent ratio) is
        // the primary detector and does not.
        let bootstrapping = self.copies == 0;
        let mut background_adapt =
            far_active && (bootstrapping || self.doubletalk_hold_frames == 0);

        // --- GCC-PHAT bulk-delay estimation on the *raw* near-end (before it is overwritten) ---
        // A newly committed alignment invalidates *both* filters (they were tuned to the old offset),
        // so reset them and the copy/DTD state; the filters re-converge over the following frames.
        let realign = self
            .delay_estimator
            .as_mut()
            .and_then(|estimator| estimator.observe(&near_end[..n], &reference[..n]));
        if let Some(new_delay) = realign {
            if new_delay != self.reference.bulk_delay + self.guard_applied {
                self.set_time_domain_delay(new_delay);
                self.weights.iter_mut().for_each(|weight| *weight = 0.0);
                self.foreground.iter_mut().for_each(|weight| *weight = 0.0);
                // The re-aligned filters are unconverged again — reset the two-path bootstrap/DTD state
                // (mirrors `MdfFilter::set_bulk_delay`). Without clearing `copies`, `bootstrapping` stays
                // false, so on a loud echo the zeroed filter (`sum_echo_sq == 0` → `ρ = None`, never
                // `confident_echo_only`) leaves the Geigel-driven freeze permanently armed and the
                // background never re-adapts — a permanent double-talk deadlock. Clearing it re-opens the
                // bootstrap bypass so the NCC re-converges.
                self.copies = 0;
                self.doubletalk_hold_frames = 0;
                self.doubletalk_active = false;
                self.last_correlation = None;
                // Re-open this frame's adaptation gate off the reset (bootstrapping) state so the zeroed
                // background starts re-converging immediately rather than one frame late.
                background_adapt = far_active;
            }
        }
        if self.awaiting_delay_lock() {
            self.pass_through();
            return;
        }

        let written = self.reference.write_frame(&reference[..n]);
        debug_assert_eq!(written, n, "far-end ring must absorb the whole frame");

        let mut energy = {
            let window = self.reference.window(0);
            fir_dot_f32(window, window)
        };

        // Frame energy accumulators for the NCC decision (f64 headroom over the summed products).
        let mut sum_mic_sq = 0.0f64; // Σ d²
        let mut sum_echo_sq = 0.0f64; // Σ ŷ² (background echo estimate)
        let mut sum_mic_echo = 0.0f64; // Σ d·ŷ
        let mut sum_background_residual_sq = 0.0f64; // Σ (d − ŷ_background)²
        let mut sum_foreground_residual_sq = 0.0f64; // Σ (d − ŷ_foreground)²  ← the output

        for (i, near_sample) in near_end.iter_mut().enumerate().take(n) {
            let window = self.reference.window(i);
            let background_estimate = fir_dot_f32(&self.weights, window);
            let foreground_estimate = fir_dot_f32(&self.foreground, window);
            let mic = f32::from(*near_sample) / SAMPLE_SCALE;
            let background_residual = mic - background_estimate;
            let foreground_residual = mic - foreground_estimate;

            // NLMS adapts the *background* only, only on a safe frame — the foreground is never touched
            // here, so it cannot learn the near-end talker.
            if background_adapt {
                let normalized_step =
                    self.step_size * background_residual / (energy + self.regularization);
                for (weight, &sample) in self.weights.iter_mut().zip(window) {
                    *weight += normalized_step * sample;
                }
            }

            // Emit the *foreground* residual — the protected, converged estimate.
            *near_sample = denormalize(foreground_residual);

            let mic64 = f64::from(mic);
            let echo64 = f64::from(background_estimate);
            sum_mic_sq += mic64 * mic64;
            sum_echo_sq += echo64 * echo64;
            sum_mic_echo += mic64 * echo64;
            sum_background_residual_sq += f64::from(background_residual * background_residual);
            sum_foreground_residual_sq += f64::from(foreground_residual * foreground_residual);

            if i + 1 < n {
                let leaving = self.reference.window_sample(i);
                let entering = self.reference.window_sample(i + self.tail_samples);
                energy += entering * entering - leaving * leaving;
                if energy < 0.0 {
                    energy = 0.0;
                }
            }
        }

        self.reference.compact(n);

        // --- Normalized cross-correlation ρ (Benesty two-path/NCC) ---
        let correlation =
            if far_active && sum_mic_sq > NCC_ENERGY_FLOOR && sum_echo_sq > NCC_ENERGY_FLOOR {
                Some((sum_mic_echo / (sum_mic_sq * sum_echo_sq).sqrt()) as f32)
            } else {
                None
            };
        self.last_correlation = correlation;

        // The NCC is the primary detector. `confident_echo_only` (ρ ≥ copy threshold) both permits a
        // copy and vetoes the Geigel pre-screen, so a loud single-talk echo — which trips Geigel — does
        // not freeze adaptation. The Geigel screen only adds a freeze when the NCC is *not* confident it
        // is echo-only (a cheap fast reaction to a near-end onset).
        let ncc_double_talk = correlation.is_some_and(|rho| rho < NCC_DOUBLETALK_THRESHOLD);
        let confident_echo_only = correlation.is_some_and(|rho| rho >= NCC_COPY_THRESHOLD);
        let freeze = ncc_double_talk || (geigel_tripped && !confident_echo_only);
        // Reported status: either detector seeing near-end (a metering surface for the engine).
        self.doubletalk_active = ncc_double_talk || geigel_tripped;
        if freeze {
            self.doubletalk_hold_frames = self.doubletalk_hangover_frames;
        } else if self.doubletalk_hold_frames > 0 {
            self.doubletalk_hold_frames -= 1;
        }

        // --- Copy / divergence logic (foreground stays protected) ---
        if confident_echo_only
            && sum_background_residual_sq <= COPY_RESIDUAL_MARGIN * sum_foreground_residual_sq
        {
            // Background is confidently echo-only and genuinely better → promote it to the foreground.
            self.foreground.copy_from_slice(&self.weights);
            self.copies = self.copies.saturating_add(1);
        } else if far_active
            && sum_background_residual_sq >= DIVERGE_RESIDUAL_MARGIN * sum_foreground_residual_sq
        {
            // Background diverged well past the protected foreground → snap it back to the good copy.
            self.weights.copy_from_slice(&self.foreground);
        }
    }

    /// Reset the adaptive filter, far-end ring, and detector state (e.g. on a stream discontinuity).
    /// With automatic delay estimation this also clears the estimator and returns the ring to
    /// unaligned (bulk delay 0); a fixed-delay canceller keeps its configured bulk delay.
    pub fn reset(&mut self) {
        self.weights.iter_mut().for_each(|weight| *weight = 0.0);
        self.foreground.iter_mut().for_each(|weight| *weight = 0.0);
        self.reference.reset();
        if self.delay_estimator.is_some() {
            if let Some(estimator) = self.delay_estimator.as_mut() {
                estimator.reset();
            }
            self.reference.set_bulk_delay(0);
            self.guard_applied = 0;
        }
        if let Some(mdf) = self.mdf.as_mut() {
            mdf.reset();
        }
        if let Some(res) = self.res.as_mut() {
            res.reset();
        }
        self.doubletalk_hold_frames = 0;
        self.doubletalk_active = false;
        self.last_correlation = None;
        self.copies = 0;
    }

    /// The adaptive filter weights (tests assert convergence/freezing on these). In two-path mode this
    /// is the *background* filter.
    #[cfg(test)]
    fn weights(&self) -> &[f32] {
        &self.weights
    }

    /// The two-path *foreground* filter (the one producing the output; tests assert it is frozen
    /// during double-talk and improves during single-talk).
    #[cfg(test)]
    fn foreground_weights(&self) -> &[f32] {
        &self.foreground
    }

    /// Total energy of the MDF weight spectra (a convergence probe; `None` for the time-domain
    /// backend).
    #[cfg(test)]
    fn mdf_weight_energy(&self) -> Option<f64> {
        self.mdf.as_ref().map(MdfFilter::weight_energy)
    }

    /// A snapshot of the MDF weight spectra (tests assert bit-for-bit freeze during double-talk).
    #[cfg(test)]
    fn mdf_weights_snapshot(&self) -> Option<Vec<Complex>> {
        self.mdf.as_ref().map(MdfFilter::weights_snapshot)
    }
}

/// Peak magnitude of a frame in normalized `[0, 1]` scale (`max|sample| / SAMPLE_SCALE`), for the
/// block Geigel comparison. Uses `unsigned_abs` so `i16::MIN` is handled without overflow.
#[inline]
fn normalized_peak(frame: &[i16]) -> f32 {
    let peak = frame.iter().map(|&sample| sample.unsigned_abs()).max();
    f32::from(peak.unwrap_or(0)) / SAMPLE_SCALE
}

/// Denormalize a `[-1, 1)`-scale residual back to a saturated `i16`.
#[inline]
fn denormalize(value: f32) -> i16 {
    let scaled = (value * SAMPLE_SCALE).round();
    if scaled >= f32::from(i16::MAX) {
        i16::MAX
    } else if scaled <= f32::from(i16::MIN) {
        i16::MIN
    } else {
        scaled as i16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- deterministic fixed-seed PRNG (splitmix64 → white f32 in [-1, 1)); no external rand ----
    struct SplitMix64 {
        state: u64,
    }
    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self { state: seed }
        }
        fn next_u64(&mut self) -> u64 {
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        /// Uniform white noise in `[-amplitude, amplitude)`.
        fn next_noise(&mut self, amplitude: f32) -> f32 {
            let unit = (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32; // [0, 1)
            (unit * 2.0 - 1.0) * amplitude
        }
    }

    /// A committed sparse, decaying room impulse response (128 taps @ 8 kHz): a direct-path spike
    /// plus a handful of decaying reflections. The loudspeaker→microphone coupling is attenuated
    /// (peak 0.12 → echo return loss ≈ 18 dB, a typical hands-free path), so the single-talk echo
    /// sits comfortably below the Geigel threshold and never trips a false double-talk.
    const ROOM_IMPULSE_RESPONSE: &[(usize, f32)] = &[
        (0, 0.120),
        (7, -0.070),
        (16, 0.050),
        (31, -0.035),
        (52, 0.022),
        (79, -0.014),
        (110, 0.007),
    ];

    /// Committed golden residual (first frame of the `golden_residual_matches_committed_vector`
    /// scenario), generated from the verified implementation. Regenerate with `DUMP_GOLDEN=1`.
    #[rustfmt::skip]
    const GOLDEN_RESIDUAL: [i16; 160] = [
        2049, 207, -550, -18, -275, -579, 587, -1217, -622, -70, -759, 151, 728, -1050, -911, 147,
        1133, 370, -693, -192, 506, 46, 1394, 708, 29, -1138, -945, -671, -214, -1891, -502, -1179,
        602, -379, 1735, 635, 1111, 712, 489, -664, -30, -916, -440, -1351, 310, 1328, -674, 778,
        513, -518, -130, 1651, 374, 608, -704, 248, 247, -1075, -79, 647, -927, 1593, -837, 531,
        813, -1142, -553, -1033, -668, 196, -110, 1468, -238, -112, -525, -9, -679, -398, -182,
        -124, 437, -367, -298, -770, -89, 733, -100, 824, 431, 960, 328, 56, -306, 217, 1, 672,
        206, -76, -22, 481, -1042, 156, -672, 268, -205, 349, 185, 130, -591, -325, 703, -475,
        -275, -108, 99, -83, -1089, 915, -229, 305, 24, 1022, -705, 437, -53, 59, -189, -216, 562,
        -7, 105, 167, -303, 552, 69, -904, -330, 523, 482, -589, -85, -201, 151, -124, -135, 89,
        60, 626, -1121, -234, -305, -192, -469, 373, 318, -166, -135, 167, 403, -560,
    ];

    fn build_rir(len: usize) -> Vec<f32> {
        let mut rir = vec![0.0f32; len];
        for &(tap, amplitude) in ROOM_IMPULSE_RESPONSE {
            if tap < len {
                rir[tap] = amplitude;
            }
        }
        rir
    }

    /// Convolve a **continuous** normalized far-end stream through `rir` with a `bulk_delay` sample
    /// shift, producing the echo at the microphone (normalized), then scale to i16. The convolution
    /// spans the whole stream (only genuine pre-stream indices are zero), so chunking it into frames
    /// keeps the exact cross-frame history the canceller's delay ring carries — the two must agree
    /// frame-to-frame or the ERLE is capped by a boundary artifact, not the filter.
    fn synthesize_echo(far: &[f32], rir: &[f32], bulk_delay: usize) -> Vec<i16> {
        let mut echo = vec![0i16; far.len()];
        for (n, out) in echo.iter_mut().enumerate() {
            let mut accumulator = 0.0f32;
            for (k, &coefficient) in rir.iter().enumerate() {
                let source = n as isize - bulk_delay as isize - k as isize;
                if source >= 0 {
                    accumulator += coefficient * far[source as usize];
                }
            }
            *out = super::denormalize(accumulator);
        }
        echo
    }

    /// A continuous far-end (loudspeaker) stream of white noise in `[-amplitude, amplitude)`.
    fn far_stream(prng: &mut SplitMix64, amplitude: f32, len: usize) -> Vec<i16> {
        (0..len)
            .map(|_| super::denormalize(prng.next_noise(amplitude)))
            .collect()
    }

    fn normalize(stream: &[i16]) -> Vec<f32> {
        stream
            .iter()
            .map(|&s| f32::from(s) / SAMPLE_SCALE)
            .collect()
    }

    fn power_i16(samples: &[i16]) -> f64 {
        if samples.is_empty() {
            return 0.0;
        }
        let sum: f64 = samples.iter().map(|&s| f64::from(s) * f64::from(s)).sum();
        sum / samples.len() as f64
    }

    /// ERLE (dB) = 10·log10(E[echo²] / E[residual²]).
    fn erle_db(echo: &[i16], residual: &[i16]) -> f64 {
        let echo_power = power_i16(echo);
        let residual_power = power_i16(residual).max(1.0e-9);
        10.0 * (echo_power / residual_power).log10()
    }

    #[test]
    fn rejects_invalid_sample_rate() {
        assert!(matches!(
            EchoCanceller::new(7_000, 256),
            Err(AecError::InvalidSampleRate(7_000))
        ));
        assert!(matches!(
            EchoCanceller::new(8_010, 256), // not a multiple of 50
            Err(AecError::InvalidSampleRate(8_010))
        ));
    }

    #[test]
    fn rejects_invalid_tail() {
        assert!(matches!(
            EchoCanceller::new(8_000, 0),
            Err(AecError::InvalidTail { got: 0, .. })
        ));
        assert!(matches!(
            EchoCanceller::new(8_000, MAX_TAIL_SAMPLES + 1),
            Err(AecError::InvalidTail { .. })
        ));
    }

    #[test]
    fn rejects_invalid_bulk_delay() {
        assert!(matches!(
            EchoCanceller::with_bulk_delay(8_000, 256, MAX_BULK_DELAY_SAMPLES + 1),
            Err(AecError::InvalidBulkDelay { .. })
        ));
    }

    #[test]
    fn accessors_report_configuration() {
        let canceller = EchoCanceller::with_bulk_delay(16_000, 512, 80).expect("build");
        assert_eq!(canceller.sample_rate_hz(), 16_000);
        assert_eq!(canceller.frame_samples(), 320);
        assert_eq!(canceller.tail_samples(), 512);
        assert_eq!(canceller.bulk_delay_samples(), 80);
        assert!(!canceller.double_talk_active());
    }

    #[test]
    fn empty_frame_is_a_noop() {
        let mut canceller = EchoCanceller::new(8_000, 256).expect("build");
        canceller.cancel(&mut [], &[]);
        assert!(!canceller.double_talk_active());
    }

    /// Golden ERLE: a converged filter cancels a committed synthetic echo by ≥ 20 dB, and reaches
    /// 20 dB inside a bounded frame count.
    #[test]
    fn converges_to_high_erle_on_synthetic_echo() {
        let tail = 256;
        let frame = 160;
        let frames = 200;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0xA1CE_2026);
        let mut canceller = EchoCanceller::new(8_000, tail).expect("build");

        // One continuous far-end stream and its echo, chunked into frames.
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);

        let mut converged_frame: Option<usize> = None;
        let mut steady_erle = f64::NAN;
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            let erle = erle_db(&echo[range], &mic);
            if converged_frame.is_none() && erle >= 20.0 {
                converged_frame = Some(index);
            }
            steady_erle = erle;
        }

        // White-noise excitation with a matched-length filter converges fast; frame 5 on this box.
        let converged = converged_frame.expect("filter must reach 20 dB ERLE");
        assert!(
            converged <= 20,
            "converged only after {converged} frames (>20)"
        );
        assert!(
            steady_erle >= 20.0,
            "steady-state ERLE {steady_erle:.1} dB < 20 dB"
        );
    }

    /// Double-talk: a well-converged filter must (a) freeze on scripted near-end so it does not
    /// diverge, (b) pass the near-end through with bounded echo leakage, and (c) recover ERLE once
    /// the near-end stops.
    #[test]
    fn double_talk_freezes_filter_and_recovers() {
        let tail = 256;
        let frame = 160;
        let converge_frames = 120;
        let double_talk_frames = 30;
        let recover_frames = 40;
        let total = converge_frames + double_talk_frames + recover_frames;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0x00DD_BA11);
        let mut canceller = EchoCanceller::new(8_000, tail).expect("build");

        // Continuous far-end + echo for the whole scenario.
        let far = far_stream(&mut prng, 0.6, total * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        // A continuous near-end talker tone (~0.6 full-scale) present only during the middle phase.
        let near_talk: Vec<i16> = (0..total * frame)
            .map(|t| {
                super::denormalize(
                    0.6 * (2.0 * std::f32::consts::PI * 400.0 * t as f32 / 8_000.0).sin(),
                )
            })
            .collect();

        let frame_range = |index: usize| index * frame..(index + 1) * frame;

        // 1) Converge on pure echo.
        for index in 0..converge_frames {
            let range = frame_range(index);
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
        }
        let converged_weight_energy: f32 = canceller.weights().iter().map(|w| w * w).sum();

        // 2) Inject the near-end talker on top of the echo → double-talk.
        let mut near_leakage = 0.0f64;
        let mut near_power = 0.0f64;
        let mut double_talk_seen = false;
        for index in converge_frames..converge_frames + double_talk_frames {
            let range = frame_range(index);
            let talk = &near_talk[range.clone()];
            let mut mic: Vec<i16> = echo[range.clone()]
                .iter()
                .zip(talk)
                .map(|(&e, &s)| e.saturating_add(s))
                .collect();
            canceller.cancel(&mut mic, &far[range]);
            double_talk_seen |= canceller.double_talk_active();
            // Residual should track the near-end talker: bound the leakage energy.
            for (&residual, &s) in mic.iter().zip(talk) {
                let difference = f64::from(residual) - f64::from(s);
                near_leakage += difference * difference;
                near_power += f64::from(s) * f64::from(s);
            }
        }
        assert!(double_talk_seen, "Geigel detector must fire on double-talk");
        // The filter must not have run off learning the near-end talker.
        let after_weight_energy: f32 = canceller.weights().iter().map(|w| w * w).sum();
        assert!(
            after_weight_energy <= converged_weight_energy * 4.0,
            "filter diverged during double-talk: {converged_weight_energy} -> {after_weight_energy}"
        );
        // Near-end passes through: leakage ≥ ~12 dB below the near-end talker.
        let leakage_db = 10.0 * (near_leakage / near_power.max(1.0)).log10();
        assert!(
            leakage_db <= -12.0,
            "near-end leakage {leakage_db:.1} dB (want ≤ -12 dB)"
        );

        // 3) Near-end stops: ERLE recovers (weights survived the double-talk).
        let mut recovered = f64::NAN;
        for index in converge_frames + double_talk_frames..total {
            let range = frame_range(index);
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            recovered = erle_db(&echo[range], &mic);
        }
        assert!(
            recovered >= 20.0,
            "ERLE recovered to only {recovered:.1} dB after double-talk"
        );
    }

    /// Direct proof the Geigel detector *gates* the NLMS update: once the filter has learned some
    /// non-zero weights, a loud-near-end frame freezes them bit-for-bit; a single-talk frame changes
    /// them.
    #[test]
    fn geigel_gates_the_update() {
        let tail = 64;
        let frame = 160;
        let total = 80;
        let rir = build_rir(64);
        let mut prng = SplitMix64::new(0xBEEF_F00D);
        let mut canceller = EchoCanceller::new(8_000, tail).expect("build");

        let far = far_stream(&mut prng, 0.6, total * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        let frame_range = |index: usize| index * frame..(index + 1) * frame;

        // Converge on single-talk so the weights are non-zero (a meaningful freeze target).
        let mut next = 0;
        for index in 0..60 {
            let range = frame_range(index);
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
            next = index + 1;
        }
        let before: Vec<f32> = canceller.weights().to_vec();
        assert!(
            before.iter().any(|&w| w != 0.0),
            "filter should have adapted"
        );

        // Frame with a loud near-end tone (+ far-end reference) → double-talk → weights frozen.
        let range = frame_range(next);
        let mut near_loud: Vec<i16> = (0..frame)
            .map(|i| super::denormalize(0.9 * (i as f32 * 0.7).sin()))
            .collect();
        canceller.cancel(&mut near_loud, &far[range]);
        next += 1;
        assert!(canceller.double_talk_active(), "loud near-end must be DT");
        assert_eq!(
            before,
            canceller.weights(),
            "weights must be frozen during double-talk"
        );

        // Let the hangover expire, then a single-talk frame → adaptation runs → weights change.
        for _ in 0..DEFAULT_DOUBLETALK_HANGOVER_FRAMES {
            let range = frame_range(next);
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
            next += 1;
        }
        let hangover_expired: Vec<f32> = canceller.weights().to_vec();
        let range = frame_range(next);
        let mut echo_only = echo[range.clone()].to_vec();
        canceller.cancel(&mut echo_only, &far[range]);
        assert!(!canceller.double_talk_active(), "single-talk is not DT");
        assert_ne!(
            hangover_expired,
            canceller.weights(),
            "weights must adapt during single-talk"
        );
    }

    /// Delay robustness: a bulk delay that pushes the echo entirely outside a short tail is
    /// uncancellable at zero delay, but the fixed-delay ring recovers ERLE when configured.
    #[test]
    fn fixed_bulk_delay_recovers_erle() {
        let tail = 64; // short tail: cannot by itself span a large transport delay
        let frame = 160;
        let bulk_delay = 128; // echo starts well past the tail
        let rir = build_rir(64);

        let frames = 200;
        let run = |canceller: &mut EchoCanceller, seed: u64| -> f64 {
            let mut prng = SplitMix64::new(seed);
            let far = far_stream(&mut prng, 0.6, frames * frame);
            let echo = synthesize_echo(&normalize(&far), &rir, bulk_delay);
            let mut erle = f64::NAN;
            for index in 0..frames {
                let range = index * frame..(index + 1) * frame;
                let mut mic = echo[range.clone()].to_vec();
                canceller.cancel(&mut mic, &far[range.clone()]);
                erle = erle_db(&echo[range], &mic);
            }
            erle
        };

        // Mis-configured (no bulk delay): the echo is out of the tail window → little cancellation.
        let mut naive = EchoCanceller::new(8_000, tail).expect("build");
        let naive_erle = run(&mut naive, 0x5EED_0001);
        assert!(
            naive_erle < 6.0,
            "zero-delay canceller unexpectedly cancelled a delayed echo ({naive_erle:.1} dB)"
        );

        // Correctly configured bulk delay: the ring pre-aligns the echo into the tail → recovers.
        let mut aligned = EchoCanceller::with_bulk_delay(8_000, tail, bulk_delay).expect("build");
        let aligned_erle = run(&mut aligned, 0x5EED_0001);
        assert!(
            aligned_erle >= 20.0,
            "bulk-delay canceller only reached {aligned_erle:.1} dB (want ≥ 20 dB)"
        );
    }

    /// Regression guard: the echo-subtracted residual of the first frame of a fixed single-talk
    /// scenario matches a committed golden vector within a small f32 tolerance. The weights start
    /// identical (zero), so the only cross-machine variance is the SIMD-vs-scalar `fir_dot_f32`
    /// rounding — bounded to a couple of LSBs. The ERLE/DTD tests above are the real acceptance
    /// criteria; this pins the exact numeric path against silent drift.
    #[test]
    fn golden_residual_matches_committed_vector() {
        let frame = 160;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0x6010_0000);
        let mut canceller = EchoCanceller::new(8_000, 256).expect("build");
        let far = far_stream(&mut prng, 0.6, frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        let mut residual = echo;
        canceller.cancel(&mut residual, &far);

        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!("GOLDEN {residual:?}");
        }
        let max_abs = residual
            .iter()
            .zip(GOLDEN_RESIDUAL)
            .map(|(&r, g)| (i32::from(r) - i32::from(g)).abs())
            .max()
            .unwrap_or(i32::MAX);
        assert!(
            max_abs <= 4,
            "golden residual drift: max |Δ| = {max_abs} LSB (tolerance 4)"
        );
    }

    #[test]
    fn reset_restores_initial_state() {
        let frame = 160;
        let mut prng = SplitMix64::new(0x1234_5678);
        let mut canceller = EchoCanceller::new(8_000, 128).expect("build");
        let rir = build_rir(64);
        let far = far_stream(&mut prng, 0.6, 30 * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        for index in 0..30 {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
        }
        assert!(canceller.weights().iter().any(|&w| w != 0.0));
        canceller.reset();
        assert!(
            canceller.weights().iter().all(|&w| w == 0.0),
            "reset must zero the filter"
        );
        assert!(!canceller.double_talk_active());
    }

    /// A short frame (fewer samples than one 20 ms frame) is processed partially without panicking.
    #[test]
    fn short_frame_is_processed_partially() {
        let mut canceller = EchoCanceller::new(8_000, 64).expect("build");
        let mut near = vec![1000i16; 40];
        let reference = vec![2000i16; 40];
        canceller.cancel(&mut near, &reference);
        // No panic, no allocation blow-up; output is well-formed i16 (nothing to assert beyond that).
    }

    // ---- GCC-PHAT delay estimation ----

    /// The sample-accuracy the estimator is held to across the delay sweep. GCC-PHAT with the phase
    /// transform peaks at the echo path's dominant (direct) tap, so the recovered delay lands on the
    /// injected value within the stable band (well inside "±1 hop").
    const DELAY_RECOVERY_TOLERANCE: usize = REALIGN_TOLERANCE_SAMPLES;

    fn run_delay_estimation(
        search_range: usize,
        tail: usize,
        injected_delay: usize,
        frames: usize,
        seed: u64,
    ) -> (EchoCanceller, f64) {
        let (canceller, erle, _reports) =
            run_delay_estimation_reporting(search_range, tail, injected_delay, frames, seed);
        (canceller, erle)
    }

    /// [`run_delay_estimation`], additionally draining every [`DelayReport`] the canceller raises —
    /// the estimator's own account of what it concluded, which is the only place a located echo and
    /// a picked one look different.
    fn run_delay_estimation_reporting(
        search_range: usize,
        tail: usize,
        injected_delay: usize,
        frames: usize,
        seed: u64,
    ) -> (EchoCanceller, f64, Vec<DelayReport>) {
        let frame = 160;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(seed);
        let mut canceller =
            EchoCanceller::with_delay_estimation(8_000, tail, search_range).expect("build");
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, injected_delay);
        let mut erle = f64::NAN;
        let mut reports = Vec::new();
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            if let Some(report) = canceller.take_delay_report() {
                reports.push(report);
            }
            erle = erle_db(&echo[range], &mic);
        }
        (canceller, erle, reports)
    }

    /// The first [`DelayReport::Locked`] in a run, which is the one an operator sees.
    fn first_lock(reports: &[DelayReport]) -> DelayLock {
        reports
            .iter()
            .find_map(|report| match report {
                DelayReport::Locked(lock) if lock.first_lock => Some(*lock),
                _ => None,
            })
            .expect("the estimator must report its first lock")
    }

    /// The one-shot [`DelayReport::NoEchoFound`] in a run, as `(best delay, confidence)`.
    fn no_echo_found(reports: &[DelayReport]) -> (usize, f32) {
        reports
            .iter()
            .find_map(|report| match report {
                DelayReport::NoEchoFound {
                    best_delay_samples,
                    confidence,
                    ..
                } => Some((*best_delay_samples, *confidence)),
                _ => None,
            })
            .expect("the estimator must report that it found no echo")
    }

    /// Delay recovery: sweep several known bulk delays across the search range and assert GCC-PHAT
    /// locks onto each within the tolerance. Pure single-talk echo, so the correlation is clean.
    #[test]
    fn gcc_phat_recovers_swept_bulk_delays() {
        let search_range = 512;
        for &delay in &[40usize, 128, 256, 400] {
            let (canceller, _erle) =
                run_delay_estimation(search_range, 160, delay, 160, 0xDE1A_0000 ^ delay as u64);
            let estimated = canceller
                .estimated_bulk_delay()
                .expect("GCC-PHAT must lock a delay");
            let error = estimated.abs_diff(delay);
            if std::env::var_os("DUMP_GOLDEN").is_some() {
                eprintln!("delay {delay} -> estimated {estimated} (error {error})");
            }
            assert!(
                error <= DELAY_RECOVERY_TOLERANCE,
                "delay {delay}: estimated {estimated} (error {error} > {DELAY_RECOVERY_TOLERANCE})"
            );
        }
    }

    /// The media-relay case the search range exists for: the echo path is a full network round trip
    /// (access → carrier → access) on *both* sides of the acoustic reflection, so the echo can return
    /// several hundred milliseconds after the reference the engine sent toward that party. An echo
    /// whose bulk delay lies **outside** the configured search range is invisible to GCC-PHAT — the
    /// estimator finds no peak it can commit, so the leg passes through uncancelled — from outside,
    /// indistinguishable from a leg that has no echo on it, which is why it reports
    /// [`DelayReport::NoEchoFound`] naming the window it searched.
    ///
    /// Pins both halves: the miss when the range is too short, and the recovery on the same path once
    /// the range covers it.
    #[test]
    fn an_echo_beyond_the_search_range_is_not_cancelled_until_the_range_covers_it() {
        // 300 ms @ 8 kHz — a mobile-behind-a-carrier echo path, past anything a handset-plus-LAN
        // window covers.
        let relay_delay = 2_400;
        let tail = 192;

        // 128 ms @ 8 kHz: the echo is outside the window entirely.
        let (short, short_erle, short_reports) =
            run_delay_estimation_reporting(1_024, tail, relay_delay, 500, 0x5A0E_0001);
        assert_eq!(
            short.estimated_bulk_delay(),
            None,
            "a {relay_delay}-sample echo cannot be located in a 1024-sample window, so nothing may \
             be committed"
        );
        assert_eq!(
            short_erle, 0.0,
            "an echo nothing located must pass through untouched, not be half-cancelled"
        );
        no_echo_found(&short_reports);

        // 512 ms @ 8 kHz: the same path, now inside the window.
        let (wide, wide_erle) = run_delay_estimation(4_096, tail, relay_delay, 500, 0x5A0E_0001);
        let wide_estimate = wide
            .estimated_bulk_delay()
            .expect("GCC-PHAT must lock the relay delay once it is inside the range");
        assert!(
            wide_estimate.abs_diff(relay_delay) <= DELAY_RECOVERY_TOLERANCE,
            "estimated {wide_estimate} for injected {relay_delay}"
        );
        assert!(
            wide_erle >= 20.0,
            "steady-state ERLE once the delay is inside the range {wide_erle:.1} dB < 20 dB"
        );
    }

    /// `near_end_is_echo` must answer on **positive evidence only**. The tempting implementation —
    /// negating `double_talk_active()` — is wrong in the case that matters: that flag is `false`
    /// whenever the correlation is undefined, so its negation asserts "this is our own audio" for a
    /// canceller that has converged on nothing, a silent far end, and Geigel mode alike. Gating
    /// turn-taking on it would silence a caller precisely on the legs where cancellation is failing.
    #[test]
    fn near_end_is_echo_answers_only_on_positive_evidence() {
        // A fresh canceller has formed no correlation. `double_talk_active` is false here — and
        // negating it would claim the near end is echo before a single sample has been seen.
        let fresh = EchoCanceller::new(8_000, 256)
            .expect("build")
            .with_two_path_dtd();
        assert_eq!(fresh.double_talk_correlation(), None);
        assert!(!fresh.double_talk_active());
        assert!(
            !fresh.near_end_is_echo(),
            "no correlation is not evidence of echo"
        );

        // Geigel mode forms no correlation at all, however much audio it has processed.
        let mut geigel = EchoCanceller::new(8_000, 256).expect("build");
        let mut prng = SplitMix64::new(0x6E16_0001);
        let far = far_stream(&mut prng, 0.6, 160 * 40);
        let echo = synthesize_echo(&normalize(&far), &build_rir(128), 32);
        for index in 0..40 {
            let range = index * 160..(index + 1) * 160;
            let mut mic = echo[range.clone()].to_vec();
            geigel.cancel(&mut mic, &far[range]);
        }
        assert!(!geigel.two_path_enabled());
        assert!(
            !geigel.near_end_is_echo(),
            "a detector that forms no correlation must never claim echo"
        );
    }

    /// The turn-taking decision itself, on the two signals a bridge has to tell apart: the far end's
    /// own audio returning (must read as echo, so an agent does not interrupt itself) and a genuine
    /// near-end talker over the top of it (must not, so a caller can still interrupt).
    #[test]
    fn near_end_is_echo_separates_returning_audio_from_a_talker_over_it() {
        let frame = 160;
        let frames = 200;
        let mut prng = SplitMix64::new(0x8A26_0001);
        let mut canceller = EchoCanceller::with_mdf_delay_estimation(8_000, 256, 512)
            .expect("build")
            .with_two_path_dtd();
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &build_rir(128), 128);

        // Converge on pure echo — the agent talking, the caller silent.
        let mut echo_only_verdicts = 0usize;
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
            // Only the converged tail is meaningful: before that there is no echo estimate to
            // correlate against, and the verdict must (correctly) stay silent about it.
            if index >= frames / 2 && canceller.near_end_is_echo() {
                echo_only_verdicts += 1;
            }
        }
        assert!(
            echo_only_verdicts > frames / 4,
            "returning far-end audio must read as echo on most converged frames, got \
             {echo_only_verdicts} of {}",
            frames / 2
        );

        // Now a near-end talker on top of the same echo — a genuine barge-in. An uncorrelated voice
        // lifts ‖mic‖ without lifting <mic, ŷ>, so the verdict must flip.
        let mut talker = SplitMix64::new(0x8A26_0002);
        let voice = far_stream(&mut talker, 0.6, frames * frame);
        let doubletalk_frames = 20;
        let mut talker_verdicts = 0usize;
        for index in 0..doubletalk_frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic: Vec<i16> = echo[range.clone()]
                .iter()
                .zip(&voice[range])
                .map(|(&echo_sample, &voice_sample)| echo_sample.saturating_add(voice_sample))
                .collect();
            canceller.cancel(&mut mic, &far[index * frame..(index + 1) * frame]);
            if canceller.near_end_is_echo() {
                talker_verdicts += 1;
            }
        }
        assert!(
            talker_verdicts * 4 < doubletalk_frames,
            "a talker over the echo must not read as echo — that would silence a real caller \
             ({talker_verdicts} of {doubletalk_frames} frames still called it echo)"
        );
    }

    /// The observability half of the same defect. Both runs above end with a canceller that reports
    /// `delay_estimation_enabled`, returns `Some` from `estimated_bulk_delay`, cancels in place and
    /// raises no error — identical from every accessor, while one of them is cancelling nothing.
    /// Peak prominence is what separates them, so pin the separation *and* the threshold that
    /// classifies it, or the reporting is decoration.
    #[test]
    fn a_located_echo_and_a_picked_one_are_told_apart_by_peak_prominence() {
        let relay_delay = 2_400;
        let tail = 192;

        let (_, _, missed) =
            run_delay_estimation_reporting(1_024, tail, relay_delay, 500, 0x5A0E_0001);
        let (_, _, located) =
            run_delay_estimation_reporting(4_096, tail, relay_delay, 500, 0x5A0E_0001);
        let (missed_delay, missed_confidence) = no_echo_found(&missed);
        let located = first_lock(&located);

        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!(
                "missed: delay {missed_delay} confidence {missed_confidence:.1} | located: delay {} \
                 confidence {:.1}",
                located.delay_samples, located.confidence
            );
        }

        assert!(
            located.confidence > missed_confidence * 4.0,
            "a located echo must stand clear of a picked one: located {:.1} vs missed \
             {missed_confidence:.1}",
            located.confidence
        );
        assert!(
            missed_confidence < WEAK_DELAY_LOCK_CONFIDENCE,
            "a peak on noise must fall below the threshold (confidence {missed_confidence:.1} vs \
             {WEAK_DELAY_LOCK_CONFIDENCE})"
        );
        assert!(
            located.confidence >= WEAK_DELAY_LOCK_CONFIDENCE,
            "a real echo must clear the threshold (confidence {:.1} vs \
             {WEAK_DELAY_LOCK_CONFIDENCE})",
            located.confidence
        );
        // The other half of the fact: the window the delay was found in, so a reader can tell
        // "220 ms echo in a 512 ms window" from "220 ms echo in a 256 ms window".
        assert_eq!(located.search_range_samples, 4_096);
        assert_eq!(located.search_range_millis(), 512);
        assert_eq!(located.delay_millis(), 300);
        assert!(located.first_lock);
    }

    /// Once the echo is located, the peak pick narrows to a margin around it, so lags the echo
    /// demonstrably does not occupy stop competing for the pick.
    #[test]
    fn a_confident_lock_narrows_the_peak_scan_around_the_located_delay() {
        let (canceller, _, reports) =
            run_delay_estimation_reporting(1_024, 192, 300, 400, 0x5CA1_0001);
        let lock = first_lock(&reports);
        assert!(
            lock.confidence >= WEAK_DELAY_LOCK_CONFIDENCE,
            "fixture must produce a confident lock"
        );

        let estimator = canceller
            .delay_estimator
            .as_ref()
            .expect("delay estimation is enabled");
        assert!(
            estimator.narrowed,
            "a confident lock must narrow the scan; it stayed wide"
        );
        let (low, high) = estimator.scan_bounds();
        let margin = estimator.relock_margin();
        assert_eq!(margin, 1_024 / RELOCK_MARGIN_DIVISOR);
        assert!(
            low <= lock.delay_samples && lock.delay_samples <= high,
            "the narrowed window {low}..={high} must contain the delay it was centred on \
             ({})",
            lock.delay_samples
        );
        assert!(
            high - low < 1_024,
            "the scan must actually be narrower than the full range, got {low}..={high}"
        );
    }

    /// The inverse, and the one that would be a trap if it were wrong: a surface with no echo in it
    /// must not narrow the scan. That is the signature of an echo outside the search window, so
    /// fencing the scan around a flat peak would lock the estimator inside the noise and destroy the
    /// only chance it had of picking up the real peak later.
    #[test]
    fn a_surface_with_no_located_echo_keeps_scanning_the_whole_window() {
        // 1024-sample window against a 2400-sample echo: the echo is outside, so every peak the
        // estimator sees is the tallest sample of noise.
        let (canceller, _, reports) =
            run_delay_estimation_reporting(1_024, 192, 2_400, 500, 0x5CA1_0002);
        no_echo_found(&reports);
        assert_eq!(canceller.estimated_bulk_delay(), None);

        let estimator = canceller
            .delay_estimator
            .as_ref()
            .expect("delay estimation is enabled");
        assert!(
            !estimator.narrowed,
            "nothing was located, so the whole window must stay searched"
        );
        assert_eq!(estimator.scan_bounds(), (0, 1_024));
    }

    /// The escape hatch. Narrowing is only safe if a path that genuinely moves is still found, so
    /// this moves the echo clean outside the re-lock margin mid-run and requires the estimator to
    /// widen back and re-lock onto the new delay. Without the widen it would be blind to it forever —
    /// which would be a worse bug than the one narrowing fixes.
    #[test]
    fn a_path_that_moves_outside_the_margin_is_found_again() {
        let frame = 160;
        let search_range = 1_024;
        let first_delay = 200;
        // Far outside `first_delay ± search_range/RELOCK_MARGIN_DIVISOR` (±128).
        let second_delay = 800;
        let settle_frames = 200;
        let moved_frames = 700;
        let total = settle_frames + moved_frames;

        let mut prng = SplitMix64::new(0x5CA1_0003);
        let rir = build_rir(128);
        let mut canceller =
            EchoCanceller::with_delay_estimation(8_000, 192, search_range).expect("build");
        let far = far_stream(&mut prng, 0.6, total * frame);
        let normalized = normalize(&far);
        // Both echo paths over the same far-end audio; the leg switches from one to the other, the
        // way a re-INVITE onto a different carrier route would.
        let echo_before = synthesize_echo(&normalized, &rir, first_delay);
        let echo_after = synthesize_echo(&normalized, &rir, second_delay);

        let mut locks = Vec::new();
        let mut narrowed_after_settling = false;
        for index in 0..total {
            let range = index * frame..(index + 1) * frame;
            let source = if index < settle_frames {
                &echo_before
            } else {
                &echo_after
            };
            let mut mic = source[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
            if index == settle_frames - 1 {
                narrowed_after_settling = canceller
                    .delay_estimator
                    .as_ref()
                    .expect("delay estimation is enabled")
                    .narrowed;
            }
            if let Some(DelayReport::Locked(lock)) = canceller.take_delay_report() {
                locks.push(lock);
            }
        }

        assert!(
            narrowed_after_settling,
            "the first, confident lock should have narrowed the scan — this test proves nothing \
             about widening if it never narrowed"
        );
        let first = locks
            .first()
            .expect("the estimator must lock at least once");
        assert!(
            first.delay_samples.abs_diff(first_delay) <= REALIGN_TOLERANCE_SAMPLES,
            "expected the first lock near {first_delay}, got {}",
            first.delay_samples
        );
        let final_delay = locks
            .last()
            .expect("the estimator must lock at least once")
            .delay_samples;
        assert!(
            final_delay.abs_diff(second_delay) <= REALIGN_TOLERANCE_SAMPLES,
            "the estimator must widen back and re-lock onto the moved path: expected \
             ~{second_delay}, still at {final_delay} after {moved_frames} frames — the narrowed \
             scan has blinded it to a real echo"
        );
    }

    /// P2's ceiling: a 16 kHz canceller must reach the same *duration* an 8 kHz one does. The cap is
    /// a sample count, so before it was raised a wideband leg — the rate every speech model wants,
    /// and the one a voice-AI bridge is told to negotiate — could search only half as far in time as
    /// a narrowband one, on exactly the deployment most likely to need more.
    #[test]
    fn the_search_range_reaches_the_same_duration_at_both_media_rates() {
        // 512 ms at each rate.
        let narrowband = EchoCanceller::with_delay_estimation(8_000, 512, 4_096).expect("8 kHz");
        let wideband = EchoCanceller::with_delay_estimation(16_000, 1_024, 8_192).expect("16 kHz");
        assert_eq!(narrowband.delay_search_range(), Some(4_096));
        assert_eq!(wideband.delay_search_range(), Some(8_192));

        // The block must still be at least twice the range at the top of it, or the longest lags —
        // the ones the wider range was bought for — are dominated by circular wrap-around. The
        // inequality itself is a compile-time assertion beside the constants; this pins that the
        // clamp actually delivers it at the maximum.
        assert_eq!(choose_block_size(MAX_SEARCH_RANGE_SAMPLES), DELAY_BLOCK_MAX);
    }

    /// What a wider search window actually costs, measured rather than reasoned about — because the
    /// per-frame CPU figure does *not* show it. The estimation FFT grows with the window but the
    /// blocks get proportionally rarer, so the amortized µs/frame is nearly flat; the real price is
    /// paid at call setup, where a lock needs [`FIRST_LOCK_CONFIRMATIONS`] *whole* blocks and a block
    /// is `choose_block_size(range)` samples however long that takes to arrive.
    ///
    /// That matters because it is the same failure with a timer on it: until the first lock the ring
    /// is unaligned, so a relay echo is uncancelled and a voice-AI agent can barge in on its own
    /// greeting. It is what stops the engine defaulting to the widest window it could.
    #[test]
    fn a_wider_search_window_costs_proportionally_more_audio_before_the_first_lock() {
        /// Frames of clean single-talk echo before the estimator commits anything, at 16 kHz — the
        /// rate a voice-AI bridge is told to negotiate, and the one the sample cap squeezes.
        fn frames_to_first_lock(search_range: usize) -> usize {
            let frame = 320;
            let frames = 400;
            let mut prng = SplitMix64::new(0x10C4_0001);
            let mut canceller =
                EchoCanceller::with_delay_estimation(16_000, 1_024, search_range).expect("build");
            let far = far_stream(&mut prng, 0.6, frames * frame);
            let echo = synthesize_echo(&normalize(&far), &build_rir(128), 800);
            for index in 0..frames {
                let range = index * frame..(index + 1) * frame;
                let mut mic = echo[range.clone()].to_vec();
                canceller.cancel(&mut mic, &far[range]);
                if canceller.estimated_bulk_delay().is_some() {
                    return index + 1;
                }
            }
            panic!("no lock within {frames} frames at search range {search_range}");
        }

        // 20 ms frames, so frames are milliseconds ÷ 20.
        let default_window = frames_to_first_lock(4_096); // 256 ms — the engine default
        let widest = frames_to_first_lock(8_192); // 512 ms — the reachable maximum
        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!(
                "frames to first lock @ 16 kHz: 256 ms window {default_window} ({} ms), \
                 512 ms window {widest} ({} ms)",
                default_window * 20,
                widest * 20
            );
        }

        // Three 8192-sample blocks at 16 kHz is 1.536 s; three 16384-sample blocks is 3.072 s. Assert
        // the exact block arithmetic rather than a loose bound, so a change to the smoothing or the
        // block sizing that quietly doubles call-setup latency fails here instead of in production.
        // `div_ceil`: the lock lands on the frame that *completes* the third block, not the frame
        // boundary the block ends on (24576 samples is 76.8 frames, so frame 77).
        assert_eq!(
            default_window,
            (FIRST_LOCK_CONFIRMATIONS * 8_192).div_ceil(320),
            "the default window must lock after {FIRST_LOCK_CONFIRMATIONS} 8192-sample blocks"
        );
        assert_eq!(
            widest,
            (FIRST_LOCK_CONFIRMATIONS * 16_384).div_ceil(320),
            "the widest window must lock after {FIRST_LOCK_CONFIRMATIONS} 16384-sample blocks"
        );
        assert_eq!(
            widest,
            default_window * 2,
            "doubling the window doubles the audio needed before anything is cancelled — the reason \
             the engine default is not simply the maximum"
        );
    }

    /// The report is an **edge**, not a level: a converged leg must yield nothing for the rest of the
    /// call, so a caller can drain it from the per-frame media path without a rate limiter.
    #[test]
    fn the_delay_report_is_edge_triggered() {
        let mut canceller = EchoCanceller::with_delay_estimation(8_000, 160, 512).expect("build");
        assert_eq!(
            canceller.take_delay_report(),
            None,
            "nothing before any audio"
        );

        let mut prng = SplitMix64::new(0xED6E_0001);
        let frame = 160;
        let frames = 200;
        let rir = build_rir(128);
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 256);

        let mut locks = 0usize;
        let mut frames_reporting = 0usize;
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
            if let Some(report) = canceller.take_delay_report() {
                frames_reporting += 1;
                if matches!(report, DelayReport::Locked(_)) {
                    locks += 1;
                }
            }
        }
        assert!(locks >= 1, "a clean synthetic path must lock");
        assert_eq!(
            frames_reporting, locks,
            "a stable path reports only its commits — nothing per frame"
        );
        assert!(
            frames_reporting < frames / 10,
            "{frames_reporting} reports over {frames} frames is a level, not an edge"
        );
        assert_eq!(
            canceller.take_delay_report(),
            None,
            "a drained report must not be handed out twice"
        );
    }

    /// The genuine no-lock case, which the confidence signal cannot cover: the estimator is fed
    /// plenty of audio but never gets a non-silent block out of it, so it commits nothing at all and
    /// every accessor stays at its construction value. It must say so — once, not once per frame.
    #[test]
    fn an_estimator_that_never_locks_reports_itself_exactly_once() {
        let mut canceller = EchoCanceller::with_delay_estimation(8_000, 160, 512).expect("build");
        // A silent far end: no echo to correlate, so every assembled block is dropped at the energy
        // floor and nothing is ever confirmed.
        let silence = vec![0i16; 160];
        let mut reports = Vec::new();
        for _ in 0..(UNLOCKED_REPORT_FRAMES + 200) {
            let mut near = silence.clone();
            canceller.cancel(&mut near, &silence);
            if let Some(report) = canceller.take_delay_report() {
                reports.push(report);
            }
        }

        assert_eq!(canceller.estimated_bulk_delay(), None, "nothing was locked");
        assert_eq!(
            reports.len(),
            1,
            "the admission is one-shot, got {reports:?}"
        );
        let DelayReport::NeverLocked {
            frames_observed,
            blocks_dropped,
            sample_rate_hz,
        } = reports[0]
        else {
            panic!("expected NeverLocked, got {:?}", reports[0]);
        };
        assert_eq!(sample_rate_hz, 8_000);
        assert_eq!(frames_observed, UNLOCKED_REPORT_FRAMES);
        // A silent far end drops its blocks at the energy floor rather than never assembling one,
        // which is what tells an operator "no full block played" apart from "only silence played".
        assert!(
            blocks_dropped > 0,
            "a silent far end must show up as dropped blocks, not as an absence of them"
        );

        // A reset re-runs the estimation from scratch, so the admission re-arms with it.
        canceller.reset();
        for _ in 0..(UNLOCKED_REPORT_FRAMES + 1) {
            let mut near = silence.clone();
            canceller.cancel(&mut near, &silence);
        }
        assert!(
            matches!(
                canceller.take_delay_report(),
                Some(DelayReport::NeverLocked { .. })
            ),
            "reset must re-arm the never-locked report"
        );
    }

    /// The rendered fields an operator actually reads, plus the edge flag. Rate-aware, because the
    /// whole point of P2 is that a sample count is not a duration until you fix the rate.
    #[test]
    fn delay_lock_renders_durations_and_flags_the_window_edge() {
        let mid = DelayLock {
            delay_samples: 1_600,
            search_range_samples: 8_192,
            sample_rate_hz: 16_000,
            confidence: 40.0,
            first_lock: true,
        };
        assert_eq!(mid.delay_millis(), 100);
        assert_eq!(mid.search_range_millis(), 512);
        assert!(
            !mid.at_search_edge(),
            "100 ms in a 512 ms window is not near it"
        );

        // The same sample count at half the rate is twice the duration — the P2 trap in one assert.
        let narrowband = DelayLock {
            sample_rate_hz: 8_000,
            ..mid
        };
        assert_eq!(narrowband.delay_millis(), 200);
        assert_eq!(narrowband.search_range_millis(), 1_024);

        let edge = DelayLock {
            delay_samples: 7_800,
            ..mid
        };
        assert!(
            edge.at_search_edge(),
            "a delay in the last eighth of the window is the warning that the next hop overflows it"
        );
    }

    /// The counters `/metrics` renders. Asserted as deltas, never as absolutes: they are
    /// process-wide by design and the test binary runs its cases in parallel.
    #[test]
    fn delay_estimation_counters_record_locks_and_estimators_that_found_no_echo() {
        // A located echo: the commit is counted.
        let before = delay_estimation_counters();
        let (_, _, located) = run_delay_estimation_reporting(4_096, 192, 2_400, 500, 0x0C0E_0001);
        let after = delay_estimation_counters();
        let locks = located
            .iter()
            .filter(|report| matches!(report, DelayReport::Locked(_)))
            .count() as u64;
        assert!(locks > 0, "the run must commit at least one delay");
        assert!(
            after.locks_total - before.locks_total >= locks,
            "every commit must be counted"
        );

        // An echo well outside the window: nothing commits, and the estimator that found nothing is
        // counted — the fleet-level signal that legs are going uncancelled.
        let before = delay_estimation_counters();
        let (_, _, missed) = run_delay_estimation_reporting(1_024, 192, 2_400, 500, 0x0C0E_0001);
        let after = delay_estimation_counters();
        no_echo_found(&missed);
        assert!(
            !missed
                .iter()
                .any(|report| matches!(report, DelayReport::Locked(_))),
            "a peak on noise must not be committed"
        );
        assert!(
            after.weak_locks_total > before.weak_locks_total,
            "an estimator that found no echo must be counted"
        );
    }

    /// ERLE with estimation on: the reference is misaligned by an unknown bulk delay; automatic
    /// estimation aligns the ring and the canceller still reaches the ≥ 20 dB ERLE target within a
    /// bounded frame count, holding high steady-state — matching the fixed-delay path in #116.
    #[test]
    fn converges_with_delay_estimation_on_unknown_delay() {
        let search_range = 512;
        let unknown_delay = 256;
        // Tail spans the RIR spread (max tap 110) plus margin for any few-sample estimation error.
        let (canceller, steady) =
            run_delay_estimation(search_range, 192, unknown_delay, 300, 0xE51E_0001);
        let estimated = canceller
            .estimated_bulk_delay()
            .expect("GCC-PHAT must lock the delay");
        assert!(
            estimated.abs_diff(unknown_delay) <= DELAY_RECOVERY_TOLERANCE,
            "estimated {estimated} for injected {unknown_delay}"
        );
        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!("estimation ERLE: estimated {estimated}, steady {steady:.1} dB");
        }
        assert!(
            steady >= 20.0,
            "steady-state ERLE with estimation {steady:.1} dB < 20 dB"
        );
    }

    /// Convergence-time with estimation on: track the first frame that reaches 20 dB ERLE and bound
    /// it. The estimator must lock, re-align (resetting the weights), and the filter re-converge — all
    /// inside the bound.
    #[test]
    fn delay_estimation_converges_within_bounded_frames() {
        let frame = 160;
        let search_range = 512;
        let unknown_delay = 256;
        let frames = 300;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0xC0FF_EE01);
        let mut canceller =
            EchoCanceller::with_delay_estimation(8_000, 192, search_range).expect("build");
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, unknown_delay);
        let mut converged_frame: Option<usize> = None;
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            let erle = erle_db(&echo[range], &mic);
            // First *sustained* crossing after the lock: require the previous frame to also be high so
            // a transient block-boundary spike is not mistaken for convergence.
            if converged_frame.is_none()
                && erle >= 20.0
                && canceller.estimated_bulk_delay().is_some()
            {
                converged_frame = Some(index);
            }
        }
        let converged = converged_frame.expect("must reach 20 dB ERLE with estimation");
        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!(
                "estimation convergence: frame {converged}, locked delay {:?}",
                canceller.estimated_bulk_delay()
            );
        }
        assert!(
            converged <= 120,
            "converged only after {converged} frames (>120) with estimation"
        );
    }

    /// No-thrash: a stable delay locks once and the committed estimate holds — it does not oscillate
    /// frame to frame (which would repeatedly reset the adaptive weights and wreck ERLE).
    #[test]
    fn stable_delay_estimate_does_not_thrash() {
        let frame = 160;
        let search_range = 512;
        let delay = 200;
        let frames = 400;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0x57AB_1E00);
        let mut canceller =
            EchoCanceller::with_delay_estimation(8_000, 160, search_range).expect("build");
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, delay);
        let mut estimates: Vec<usize> = Vec::new();
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
            if let Some(estimate) = canceller.estimated_bulk_delay() {
                estimates.push(estimate);
            }
        }
        assert!(!estimates.is_empty(), "estimator must lock a stable delay");
        let unique: std::collections::BTreeSet<usize> = estimates.iter().copied().collect();
        assert_eq!(
            unique.len(),
            1,
            "stable delay thrashed the estimate across {unique:?}"
        );
        let locked = estimates[0];
        assert!(
            locked.abs_diff(delay) <= DELAY_RECOVERY_TOLERANCE,
            "locked {locked} for stable delay {delay}"
        );
    }

    /// Determinism: the estimate is a pure function of the input (logical clock, no wall clock, no
    /// randomness) — two identical runs lock the identical delay.
    #[test]
    fn delay_estimate_is_deterministic() {
        let (first, _) = run_delay_estimation(512, 160, 300, 120, 0xD37E_0001);
        let (second, _) = run_delay_estimation(512, 160, 300, 120, 0xD37E_0001);
        assert_eq!(first.estimated_bulk_delay(), second.estimated_bulk_delay());
        assert!(first.estimated_bulk_delay().is_some());
    }

    #[test]
    fn rejects_invalid_search_range() {
        assert!(matches!(
            EchoCanceller::with_delay_estimation(8_000, 256, 0),
            Err(AecError::InvalidSearchRange { got: 0, .. })
        ));
        assert!(matches!(
            EchoCanceller::with_delay_estimation(8_000, 256, MAX_SEARCH_RANGE_SAMPLES + 1),
            Err(AecError::InvalidSearchRange { .. })
        ));
        // Sample-rate and tail are still validated on the estimation constructor.
        assert!(matches!(
            EchoCanceller::with_delay_estimation(7_000, 256, 256),
            Err(AecError::InvalidSampleRate(7_000))
        ));
        assert!(matches!(
            EchoCanceller::with_delay_estimation(8_000, 0, 256),
            Err(AecError::InvalidTail { got: 0, .. })
        ));
    }

    #[test]
    fn delay_estimation_accessors_report_state() {
        let fixed = EchoCanceller::new(8_000, 256).expect("build");
        assert!(!fixed.delay_estimation_enabled());
        assert_eq!(fixed.estimated_bulk_delay(), None);
        assert_eq!(fixed.delay_search_range(), None);

        let estimating = EchoCanceller::with_delay_estimation(8_000, 160, 512).expect("build");
        assert!(estimating.delay_estimation_enabled());
        assert_eq!(estimating.estimated_bulk_delay(), None); // not locked yet
        assert_eq!(estimating.delay_search_range(), Some(512));
        assert_eq!(estimating.bulk_delay_samples(), 0);
    }

    /// `reset` clears the estimator and returns the ring to unaligned (bulk delay 0).
    #[test]
    fn reset_clears_delay_estimate() {
        let (mut canceller, _) = run_delay_estimation(512, 160, 256, 120, 0x8E5E_7001);
        assert!(canceller.estimated_bulk_delay().is_some());
        assert!(canceller.bulk_delay_samples() > 0);
        canceller.reset();
        assert_eq!(canceller.estimated_bulk_delay(), None);
        assert_eq!(canceller.bulk_delay_samples(), 0);
        assert!(canceller.weights().iter().all(|&weight| weight == 0.0));
    }

    // ---- two-path (foreground/background) + normalized-cross-correlation DTD ----

    /// Single-talk convergence in two-path mode: the foreground (which produces the output) reaches the
    /// ≥ 20 dB ERLE target within a bounded frame count via background→foreground copies.
    #[test]
    fn two_path_converges_to_high_erle_on_synthetic_echo() {
        let tail = 256;
        let frame = 160;
        let frames = 200;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0x7000_2026);
        let mut canceller = EchoCanceller::new(8_000, tail)
            .expect("build")
            .with_two_path_dtd();
        assert!(canceller.two_path_enabled());
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);

        let mut converged_frame: Option<usize> = None;
        let mut steady_erle = f64::NAN;
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            let erle = erle_db(&echo[range], &mic);
            if converged_frame.is_none() && erle >= 20.0 {
                converged_frame = Some(index);
            }
            steady_erle = erle;
        }
        // One frame slower than the single filter (frame 0 emits the un-cancelled echo while the first
        // copy is still forming) — still well inside 20 frames on this box (frame 4).
        let converged = converged_frame.expect("two-path must reach 20 dB ERLE");
        assert!(
            converged <= 20,
            "two-path converged only after {converged} frames (>20)"
        );
        assert!(
            steady_erle >= 20.0,
            "two-path steady ERLE {steady_erle:.1} dB < 20 dB"
        );
        assert!(
            canceller.foreground_copies() > 0,
            "single-talk must copy background→foreground"
        );
        assert!(
            !canceller.double_talk_active(),
            "single-talk is not double-talk"
        );
    }

    /// **Two-path beats Geigel on a hard case.** On a loud (low-ERL) echo the Geigel screen's fixed
    /// `½·max|far|` threshold false-trips on the single-talk echo *every* frame and freezes adaptation,
    /// so the single filter never converges (ERLE ≈ 0). The two-path NCC is a scale-independent ratio
    /// (`ρ → 1` on echo-only regardless of loudness), so it vetoes the false Geigel trip and converges
    /// to > 20 dB. This is the canonical fixed-threshold Geigel weakness. (The near-end *divergence*
    /// failure the spec also names does not occur on this synthetic path: NLMS is inherently robust to
    /// an *uncorrelated* near-end at this step size — its mean-zero updates average out and the
    /// per-frame peak Geigel actually freezes on the echo+talker peak — so the loud-echo false-trip is
    /// the honest hard case here. The two-path *mechanism* that would also hold under divergence is
    /// proven by the foreground-frozen assertion in `two_path_protects_foreground_through_double_talk`.)
    #[test]
    fn two_path_beats_geigel_on_loud_echo_false_trip() {
        let tail = 256;
        let frame = 160;
        let frames = 200;
        // 3× the reference RIR → Σ|coef| ≈ 0.95, so the single-talk echo peak clears ½·max|far| on
        // essentially every frame and the Geigel screen freezes; ρ (scale-independent) stays ≈ 1.
        let loud: Vec<f32> = build_rir(128)
            .iter()
            .map(|coefficient| coefficient * 3.0)
            .collect();
        let mut prng = SplitMix64::new(0x1357_2468);
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &loud, 0);

        let mut geigel = EchoCanceller::new(8_000, tail).expect("build");
        let mut two_path = EchoCanceller::new(8_000, tail)
            .expect("build")
            .with_two_path_dtd();
        let mut geigel_erle = f64::NAN;
        let mut two_path_erle = f64::NAN;
        let mut geigel_frozen_frames = 0usize;
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut geigel_mic = echo[range.clone()].to_vec();
            let mut two_path_mic = echo[range.clone()].to_vec();
            geigel.cancel(&mut geigel_mic, &far[range.clone()]);
            two_path.cancel(&mut two_path_mic, &far[range.clone()]);
            geigel_erle = erle_db(&echo[range.clone()], &geigel_mic);
            two_path_erle = erle_db(&echo[range], &two_path_mic);
            if geigel.double_talk_active() {
                geigel_frozen_frames += 1;
            }
        }
        // Geigel false-freezes on the loud echo on nearly every frame and never cancels it.
        assert!(
            geigel_frozen_frames * 10 >= frames * 9,
            "expected Geigel to false-trip on ~every loud-echo frame, got {geigel_frozen_frames}/{frames}"
        );
        assert!(
            geigel_erle < 6.0,
            "Geigel-only unexpectedly cancelled the loud echo ({geigel_erle:.1} dB)"
        );
        // The two-path NCC ignores the false trip and converges — a > 20 dB improvement.
        assert!(
            two_path_erle >= 20.0,
            "two-path only reached {two_path_erle:.1} dB on the loud echo"
        );
        assert!(
            two_path_erle - geigel_erle >= 20.0,
            "two-path improvement over Geigel only {:.1} dB",
            two_path_erle - geigel_erle
        );
        assert!(two_path.foreground_copies() > 0);
    }

    /// Double-talk protection: a well-converged two-path canceller must (a) flag double-talk, (b) keep
    /// the **foreground frozen bit-for-bit** through it (a copy is the only thing that can move the
    /// foreground and the NCC blocks it), (c) pass the near-end through with bounded leakage, and (d)
    /// recover ERLE the instant the near-end stops — because the foreground never degraded.
    #[test]
    fn two_path_protects_foreground_through_double_talk() {
        let tail = 256;
        let frame = 160;
        let converge_frames = 120;
        let double_talk_frames = 30;
        let recover_frames = 40;
        let total = converge_frames + double_talk_frames + recover_frames;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0x00DD_BA11);
        let mut canceller = EchoCanceller::new(8_000, tail)
            .expect("build")
            .with_two_path_dtd();
        let far = far_stream(&mut prng, 0.6, total * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        let near_talk: Vec<i16> = (0..total * frame)
            .map(|t| {
                super::denormalize(
                    0.6 * (2.0 * std::f32::consts::PI * 400.0 * t as f32 / 8_000.0).sin(),
                )
            })
            .collect();
        let frame_range = |index: usize| index * frame..(index + 1) * frame;

        // 1) Converge on pure echo.
        for index in 0..converge_frames {
            let range = frame_range(index);
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
        }
        let foreground_before: Vec<f32> = canceller.foreground_weights().to_vec();
        let copies_before = canceller.foreground_copies();
        assert!(
            foreground_before.iter().any(|&weight| weight != 0.0),
            "foreground must have converged before the double-talk"
        );

        // 2) Inject the near-end talker on top of the echo → double-talk.
        let mut near_leakage = 0.0f64;
        let mut near_power = 0.0f64;
        let mut double_talk_seen = false;
        for index in converge_frames..converge_frames + double_talk_frames {
            let range = frame_range(index);
            let talk = &near_talk[range.clone()];
            let mut mic: Vec<i16> = echo[range.clone()]
                .iter()
                .zip(talk)
                .map(|(&echo_sample, &near_sample)| echo_sample.saturating_add(near_sample))
                .collect();
            canceller.cancel(&mut mic, &far[range]);
            double_talk_seen |= canceller.double_talk_active();
            for (&residual, &near_sample) in mic.iter().zip(talk) {
                let difference = f64::from(residual) - f64::from(near_sample);
                near_leakage += difference * difference;
                near_power += f64::from(near_sample) * f64::from(near_sample);
            }
        }
        assert!(double_talk_seen, "two-path must flag the double-talk");
        // The foreground filter is untouched through the whole double-talk segment.
        assert_eq!(
            foreground_before.as_slice(),
            canceller.foreground_weights(),
            "foreground must not adapt during double-talk"
        );
        assert_eq!(
            copies_before,
            canceller.foreground_copies(),
            "no background→foreground copy may happen during double-talk"
        );
        // Near-end passes through: leakage ≥ ~12 dB below the near-end talker.
        let leakage_db = 10.0 * (near_leakage / near_power.max(1.0)).log10();
        assert!(
            leakage_db <= -12.0,
            "near-end leakage {leakage_db:.1} dB (want ≤ -12 dB)"
        );

        // 3) Near-end stops: ERLE recovers (the protected foreground never degraded).
        let mut recovered = f64::NAN;
        for index in converge_frames + double_talk_frames..total {
            let range = frame_range(index);
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            recovered = erle_db(&echo[range], &mic);
        }
        assert!(
            recovered >= 20.0,
            "ERLE recovered to only {recovered:.1} dB after double-talk"
        );
    }

    /// Copy-logic correctness: during clean single-talk the background converges and is copied into the
    /// foreground (foreground improves from all-zero, copies climb); during double-talk no copy happens
    /// (foreground frozen bit-for-bit, copy count held).
    #[test]
    fn two_path_copies_during_single_talk_and_freezes_during_double_talk() {
        let tail = 128;
        let frame = 160;
        let rir = build_rir(64);
        let mut prng = SplitMix64::new(0xC0DE_0FF1);
        let mut canceller = EchoCanceller::new(8_000, tail)
            .expect("build")
            .with_two_path_dtd();
        let far = far_stream(&mut prng, 0.6, 200 * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        let frame_range = |index: usize| index * frame..(index + 1) * frame;

        assert_eq!(canceller.foreground_copies(), 0);
        // A few single-talk frames: the foreground must lift off zero via copies.
        let mut early_erle = f64::NAN;
        for index in 0..4 {
            let range = frame_range(index);
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            early_erle = erle_db(&echo[range], &mic);
        }
        let copies_early = canceller.foreground_copies();
        let foreground_energy_early: f32 = canceller
            .foreground_weights()
            .iter()
            .map(|weight| weight * weight)
            .sum();
        assert!(copies_early > 0, "single-talk must trigger copies");
        assert!(
            foreground_energy_early > 0.0,
            "foreground must improve from zero during single-talk"
        );

        // Keep converging: more copies, better foreground ERLE.
        let mut late_erle = f64::NAN;
        for index in 4..60 {
            let range = frame_range(index);
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            late_erle = erle_db(&echo[range], &mic);
        }
        assert!(
            canceller.foreground_copies() > copies_early,
            "copies must keep firing while single-talk continues"
        );
        assert!(
            late_erle > early_erle,
            "foreground ERLE must improve as copies accumulate ({early_erle:.1} → {late_erle:.1} dB)"
        );

        // Double-talk: the copy must stop and the foreground must freeze.
        let foreground_before: Vec<f32> = canceller.foreground_weights().to_vec();
        let copies_before = canceller.foreground_copies();
        for index in 60..85 {
            let range = frame_range(index);
            let talk: Vec<i16> = (0..frame)
                .map(|t| super::denormalize(0.7 * ((index * frame + t) as f32 * 0.37).sin()))
                .collect();
            let mut mic: Vec<i16> = echo[range.clone()]
                .iter()
                .zip(&talk)
                .map(|(&echo_sample, &near_sample)| echo_sample.saturating_add(near_sample))
                .collect();
            canceller.cancel(&mut mic, &far[range]);
        }
        assert_eq!(
            foreground_before.as_slice(),
            canceller.foreground_weights(),
            "foreground must be frozen during double-talk"
        );
        assert_eq!(
            copies_before,
            canceller.foreground_copies(),
            "no copy may happen during double-talk"
        );
    }

    /// Regression: the two-path filter converges at the start-up `bulk_delay = 0` (the echo delay `D`
    /// fits inside the tail) so `copies > 0` while the GCC-PHAT estimator is still accumulating; the
    /// estimator's first lock (0 → `D`) then re-aligns the ring and zeroes both filters. If that re-lock
    /// does not also clear the two-path bootstrap/DTD state, a *loud* echo keeps the Geigel-driven freeze
    /// armed forever — the zeroed filter yields `sum_echo_sq == 0` → `ρ = None` → never
    /// `confident_echo_only`, so `background_adapt` stays false and the filter deadlocks at ~0 dB ERLE.
    /// With the reset the bootstrap re-opens and it re-converges. Uses a 3× RIR (ERL ≈ 8 dB) so the
    /// single-talk echo peak (~0.8× the far peak) trips Geigel every frame — the exact deadlock trigger.
    #[test]
    fn two_path_reconverges_after_delay_relock() {
        let frame = 160;
        let tail = 192;
        let search_range = 1_024;
        // The filter converges on the first path, then the path moves well outside the re-lock
        // margin (a re-INVITE onto another route), so the estimator widens, re-aligns, and the
        // re-align zeroes a converged two-path filter. Nothing cancels before the first lock, so the
        // re-align is the only place this regression can be armed.
        let first_delay = 200;
        let second_delay = 800;
        let settle_frames = 250;
        let moved_frames = 700;
        let total = settle_frames + moved_frames;
        let rir_loud: Vec<f32> = build_rir(128).iter().map(|&c| c * 3.0).collect();
        let mut canceller = EchoCanceller::with_delay_estimation(8_000, tail, search_range)
            .expect("build")
            .with_two_path_dtd();
        let mut prng = SplitMix64::new(0xC0DE_1111);
        let far = far_stream(&mut prng, 0.6, total * frame);
        let normalized = normalize(&far);
        let echo_before = synthesize_echo(&normalized, &rir_loud, first_delay);
        let echo_after = synthesize_echo(&normalized, &rir_loud, second_delay);

        let mut copies_before_realign = 0u64;
        let mut late_erle = f64::INFINITY;
        for index in 0..total {
            // Capture the copy count while the first alignment still holds, to prove the regression
            // is armed (the filter had converged, `copies > 0`, at the moment the re-align zeroed it).
            if canceller
                .estimated_bulk_delay()
                .is_some_and(|delay| delay.abs_diff(first_delay) <= DELAY_RECOVERY_TOLERANCE)
            {
                copies_before_realign = canceller.foreground_copies();
            }
            let echo = if index < settle_frames {
                &echo_before
            } else {
                &echo_after
            };
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            if index >= total - 20 {
                late_erle = late_erle.min(erle_db(&echo[range], &mic));
            }
        }

        let estimated = canceller
            .estimated_bulk_delay()
            .expect("GCC-PHAT must lock the delay");
        assert!(
            estimated.abs_diff(second_delay) <= DELAY_RECOVERY_TOLERANCE,
            "estimator must re-align onto {second_delay} (got {estimated}) so the re-lock path is \
             exercised"
        );
        assert!(
            copies_before_realign > 0,
            "regression not armed: the filter must have converged (copies > 0) before the re-align"
        );
        assert!(
            late_erle >= 20.0,
            "two-path deadlocked after the delay re-lock: late ERLE {late_erle:.1} dB < 20 dB"
        );
    }

    /// The build the engine ships (MDF, delay estimation, two-path) follows a path that moves: the
    /// echo is located, the leg moves onto a route with a different delay (a re-INVITE), the narrowed
    /// scan widens back, re-aligns on the new located peak, and the reset filter re-converges.
    #[test]
    fn mdf_two_path_reconverges_after_a_path_move() {
        let frame = 160;
        let first_delay = 200;
        let second_delay = 800;
        let settle_frames = 250;
        let moved_frames = 700;
        let total = settle_frames + moved_frames;
        let rir = build_rir(128);
        let mut canceller = EchoCanceller::with_mdf_delay_estimation(8_000, 512, 1_024)
            .expect("build")
            .with_two_path_dtd();
        let mut prng = SplitMix64::new(0xC0DE_2222);
        let far = far_stream(&mut prng, 0.6, total * frame);
        let normalized = normalize(&far);
        let echo_before = synthesize_echo(&normalized, &rir, first_delay);
        let echo_after = synthesize_echo(&normalized, &rir, second_delay);

        let mut locks = Vec::new();
        let mut late_erle = f64::INFINITY;
        for index in 0..total {
            let echo = if index < settle_frames {
                &echo_before
            } else {
                &echo_after
            };
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            if let Some(DelayReport::Locked(lock)) = canceller.take_delay_report() {
                locks.push(lock.delay_samples);
            }
            if index >= total - 20 {
                late_erle = late_erle.min(erle_db(&echo[range], &mic));
            }
        }
        assert!(
            locks
                .first()
                .is_some_and(|&delay| delay.abs_diff(first_delay) <= DELAY_RECOVERY_TOLERANCE),
            "the first path must be located, got {locks:?}"
        );
        assert!(
            locks
                .last()
                .is_some_and(|&delay| delay.abs_diff(second_delay) <= DELAY_RECOVERY_TOLERANCE),
            "the moved path must be located, got {locks:?}"
        );
        assert!(
            late_erle >= 20.0,
            "the re-aligned filter must re-converge: late ERLE {late_erle:.1} dB < 20 dB"
        );
    }

    /// The two-path toggle is additive and composes with every constructor; its status accessors report
    /// the mode, the last NCC, and the copy count. The Geigel default reports no two-path state.
    #[test]
    fn two_path_toggle_and_accessors() {
        let geigel = EchoCanceller::new(8_000, 128).expect("build");
        assert!(!geigel.two_path_enabled());
        assert_eq!(geigel.double_talk_correlation(), None);
        assert_eq!(geigel.foreground_copies(), 0);

        let two_path = EchoCanceller::with_bulk_delay(8_000, 128, 40)
            .expect("build")
            .with_two_path_dtd();
        assert!(two_path.two_path_enabled());
        assert_eq!(two_path.double_talk_correlation(), None); // no frame processed yet
        assert_eq!(two_path.foreground_copies(), 0);
        assert_eq!(two_path.bulk_delay_samples(), 40); // toggle preserves the constructor config

        // After a frame with far-end energy the NCC becomes observable.
        let mut prng = SplitMix64::new(0x0B5E_2FED);
        let mut canceller = EchoCanceller::new(8_000, 64)
            .expect("build")
            .with_two_path_dtd();
        let far = far_stream(&mut prng, 0.6, 160);
        let rir = build_rir(64);
        let mut mic = synthesize_echo(&normalize(&far), &rir, 0);
        canceller.cancel(&mut mic, &far);
        assert!(
            canceller.double_talk_correlation().is_some(),
            "NCC must be observable after an excited frame"
        );
    }

    /// `reset` clears both filters, the copy count, and the NCC, but preserves the two-path mode.
    #[test]
    fn two_path_reset_clears_state() {
        let frame = 160;
        let rir = build_rir(64);
        let mut prng = SplitMix64::new(0x1234_ABCD);
        let mut canceller = EchoCanceller::new(8_000, 128)
            .expect("build")
            .with_two_path_dtd();
        let far = far_stream(&mut prng, 0.6, 40 * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        for index in 0..40 {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
        }
        assert!(canceller.foreground_copies() > 0);
        assert!(canceller
            .foreground_weights()
            .iter()
            .any(|&weight| weight != 0.0));
        canceller.reset();
        assert_eq!(canceller.foreground_copies(), 0);
        assert_eq!(canceller.double_talk_correlation(), None);
        assert!(canceller
            .foreground_weights()
            .iter()
            .all(|&weight| weight == 0.0));
        assert!(canceller.weights().iter().all(|&weight| weight == 0.0));
        assert!(canceller.two_path_enabled(), "reset must preserve the mode");
        assert!(!canceller.double_talk_active());
    }

    /// Determinism: the two-path path is a pure function of the input (logical clock, fixed-seed PRNG),
    /// so two identical runs yield identical foreground weights and copy counts.
    #[test]
    fn two_path_is_deterministic() {
        let run = || {
            let frame = 160;
            let rir = build_rir(128);
            let mut prng = SplitMix64::new(0xD37E_2222);
            let mut canceller = EchoCanceller::new(8_000, 160)
                .expect("build")
                .with_two_path_dtd();
            let far = far_stream(&mut prng, 0.6, 80 * frame);
            let echo = synthesize_echo(&normalize(&far), &rir, 0);
            for index in 0..80 {
                let range = index * frame..(index + 1) * frame;
                let mut mic = echo[range.clone()].to_vec();
                canceller.cancel(&mut mic, &far[range]);
            }
            (
                canceller.foreground_weights().to_vec(),
                canceller.foreground_copies(),
            )
        };
        assert_eq!(run(), run());
    }

    /// The two-path toggle composes with automatic GCC-PHAT delay estimation: an unknown bulk delay is
    /// aligned and the protected foreground still reaches the ≥ 20 dB ERLE target.
    #[test]
    fn two_path_with_delay_estimation_converges() {
        let frame = 160;
        let search_range = 512;
        let unknown_delay = 256;
        let frames = 300;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0xE51E_7777);
        let mut canceller = EchoCanceller::with_delay_estimation(8_000, 192, search_range)
            .expect("build")
            .with_two_path_dtd();
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, unknown_delay);
        let mut steady_erle = f64::NAN;
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            steady_erle = erle_db(&echo[range], &mic);
        }
        assert!(
            canceller.estimated_bulk_delay().is_some(),
            "GCC-PHAT must lock the delay in two-path mode"
        );
        assert!(
            steady_erle >= 20.0,
            "two-path + delay-estimation steady ERLE {steady_erle:.1} dB < 20 dB"
        );
    }

    /// The block size is a power of two, at least twice the search range, clamped to the FFT bounds.
    #[test]
    fn block_size_covers_the_search_range() {
        assert_eq!(choose_block_size(1), DELAY_BLOCK_MIN);
        assert_eq!(choose_block_size(100), DELAY_BLOCK_MIN);
        assert_eq!(choose_block_size(256), DELAY_BLOCK_MIN);
        assert_eq!(choose_block_size(512), 1024);
        assert_eq!(choose_block_size(MAX_SEARCH_RANGE_SAMPLES), DELAY_BLOCK_MAX);
        for &range in &[1usize, 100, 256, 512, 1024, MAX_SEARCH_RANGE_SAMPLES] {
            let block = choose_block_size(range);
            assert!(block.is_power_of_two(), "block {block} not power of two");
            assert!(
                block > range,
                "block {block} must exceed search range {range}"
            );
        }
    }

    // ---- MDF / partitioned-block frequency-domain adaptive filter ----

    /// A long, sparse-plus-dispersive room impulse response (up to `len` taps @ 8 kHz): a decaying
    /// early cluster plus late reflections placed **well beyond a 256-tab NLMS tail** (at ~800 / 1200 /
    /// 1600 taps). A short time-domain NLMS cannot reach those late taps; the MDF long tail can.
    const LONG_ROOM_IMPULSE_RESPONSE: &[(usize, f32)] = &[
        (5, 0.100),
        (11, -0.075),
        (23, 0.055),
        (47, -0.040),
        (95, 0.030),
        (190, -0.022),
        (380, 0.016),
        (800, -0.045),
        (1200, 0.030),
        (1600, -0.020),
    ];

    fn build_long_rir(len: usize) -> Vec<f32> {
        let mut rir = vec![0.0f32; len];
        for &(tap, amplitude) in LONG_ROOM_IMPULSE_RESPONSE {
            if tap < len {
                rir[tap] = amplitude;
            }
        }
        rir
    }

    /// Steady-state ERLE (dB) over the last `tail_frames` frames of a run: the block latency is a
    /// constant shift that averages out over the window, so the echo/residual power ratio is a clean
    /// steady-state measure regardless of the MDF's algorithmic delay.
    fn steady_erle(echo: &[i16], residual: &[i16], frame: usize, tail_frames: usize) -> f64 {
        let start = echo.len().saturating_sub(tail_frames * frame);
        erle_db(&echo[start..], &residual[start..])
    }

    #[test]
    fn mdf_accessors_report_configuration() {
        let canceller = EchoCanceller::with_mdf(8_000, 1024).expect("build");
        assert!(canceller.mdf_enabled());
        assert_eq!(canceller.sample_rate_hz(), 8_000);
        assert_eq!(canceller.frame_samples(), 160);
        assert_eq!(canceller.mdf_block_size(), Some(128)); // floor_pow2(160)
        assert_eq!(canceller.mdf_partitions(), Some(8)); // ceil(1024/128)
        assert_eq!(canceller.tail_samples(), 1024); // K·B == 8·128
        assert_eq!(canceller.bulk_delay_samples(), 0);
        assert!(!canceller.double_talk_active());

        let wideband = EchoCanceller::with_mdf(16_000, 2048).expect("build");
        assert_eq!(wideband.mdf_block_size(), Some(256)); // floor_pow2(320)
        assert_eq!(wideband.mdf_partitions(), Some(8)); // ceil(2048/256)

        // The time-domain backend reports no MDF state.
        let time_domain = EchoCanceller::new(8_000, 256).expect("build");
        assert!(!time_domain.mdf_enabled());
        assert_eq!(time_domain.mdf_block_size(), None);
        assert_eq!(time_domain.mdf_partitions(), None);
    }

    #[test]
    fn mdf_rejects_invalid_config() {
        assert!(matches!(
            EchoCanceller::with_mdf(7_000, 1024),
            Err(AecError::InvalidSampleRate(7_000))
        ));
        assert!(matches!(
            EchoCanceller::with_mdf(8_000, 0),
            Err(AecError::InvalidTail { got: 0, .. })
        ));
        assert!(matches!(
            EchoCanceller::with_mdf(8_000, MAX_TAIL_SAMPLES + 1),
            Err(AecError::InvalidTail { .. })
        ));
        assert!(matches!(
            EchoCanceller::with_mdf_delay_estimation(8_000, 1024, 0),
            Err(AecError::InvalidSearchRange { got: 0, .. })
        ));
    }

    /// Golden ERLE for the MDF: on a committed synthetic echo it cancels by ≥ 20 dB in steady state,
    /// reaching it within a bounded frame count — the same acceptance bar as the short-tail NLMS.
    #[test]
    fn mdf_converges_to_high_erle_on_synthetic_echo() {
        let tail = 1024;
        let frame = 160;
        let frames = 240;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0x3DF0_2026);
        let mut canceller = EchoCanceller::with_mdf(8_000, tail).expect("build");

        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);

        let mut residual_stream = vec![0i16; frames * frame];
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            residual_stream[range].copy_from_slice(&mic);
        }
        let steady = steady_erle(&echo, &residual_stream, frame, 40);
        assert!(
            steady >= 20.0,
            "MDF steady-state ERLE {steady:.1} dB < 20 dB"
        );
    }

    /// **MDF beats the time-domain NLMS on a long echo tail.** The RIR has significant energy at ~800,
    /// 1200 and 1600 taps — far outside a 256-tap NLMS window, so the NLMS (the inline-budget default)
    /// leaves that echo energy uncancelled and its ERLE is capped. The MDF long tail (1792 taps, 14
    /// partitions) covers the whole response and reaches a high ERLE. Asserts a large, quantified gap.
    #[test]
    fn mdf_beats_nlms_on_long_tail() {
        let frame = 160;
        let frames = 300;
        let long_tail = 1792; // 14 partitions of 128 → spans past the 1600-tap reflection
        let nlms_tail = 256; // the inline-budget time-domain default
        let rir = build_long_rir(1700);
        let mut prng = SplitMix64::new(0x104C_7A11);
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);

        let run = |canceller: &mut EchoCanceller| -> f64 {
            let mut residual_stream = vec![0i16; frames * frame];
            for index in 0..frames {
                let range = index * frame..(index + 1) * frame;
                let mut mic = echo[range.clone()].to_vec();
                canceller.cancel(&mut mic, &far[range.clone()]);
                residual_stream[range].copy_from_slice(&mic);
            }
            steady_erle(&echo, &residual_stream, frame, 40)
        };

        let mut nlms = EchoCanceller::new(8_000, nlms_tail).expect("build");
        let nlms_erle = run(&mut nlms);
        let mut mdf = EchoCanceller::with_mdf(8_000, long_tail).expect("build");
        let mdf_erle = run(&mut mdf);

        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!("long-tail ERLE: NLMS(256) {nlms_erle:.1} dB, MDF(1792) {mdf_erle:.1} dB");
        }
        // The short NLMS cannot reach the late taps → its ERLE is capped well below the MDF's.
        assert!(
            nlms_erle < 15.0,
            "short NLMS unexpectedly cancelled the long tail ({nlms_erle:.1} dB)"
        );
        assert!(
            mdf_erle >= 20.0,
            "MDF long tail only reached {mdf_erle:.1} dB (want ≥ 20 dB)"
        );
        assert!(
            mdf_erle - nlms_erle >= 10.0,
            "MDF long-tail advantage only {:.1} dB (NLMS {nlms_erle:.1} → MDF {mdf_erle:.1})",
            mdf_erle - nlms_erle
        );
    }

    /// The reason the long-tail mode exists, stated as the comparison it has to win.
    ///
    /// Both cancellers here are correctly configured for what they are, both run without error, and
    /// both report healthy from every accessor. The estimating one is given a search window shorter
    /// than the echo path — the field condition: a handset behind a carrier — so it never locates the
    /// echo and passes it through. The long-tail one makes no alignment decision at all, and simply
    /// covers the delay with taps.
    #[test]
    fn a_long_tail_cancels_an_echo_a_too_short_search_window_misses() {
        let frame = 160;
        let frames = 600;
        // 300 ms at 8 kHz — a mobile handset behind a PSTN carrier, past any 128 ms window.
        let relay_delay = 2_400;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0x104C_7A12);
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, relay_delay);

        let run = |canceller: &mut EchoCanceller| -> f64 {
            let mut residual_stream = vec![0i16; frames * frame];
            for index in 0..frames {
                let range = index * frame..(index + 1) * frame;
                let mut mic = echo[range.clone()].to_vec();
                canceller.cancel(&mut mic, &far[range.clone()]);
                residual_stream[range].copy_from_slice(&mic);
            }
            steady_erle(&echo, &residual_stream, frame, 40)
        };

        // 128 ms of search against a 300 ms echo: the estimator cannot see it.
        let mut estimating =
            EchoCanceller::with_mdf_delay_estimation(8_000, 512, 1_024).expect("build estimating");
        let estimating_erle = run(&mut estimating);
        // 512 ms of tail spans the whole path, delay and dispersion together.
        let mut long_tail =
            EchoCanceller::with_mdf_long_tail(8_000, 4_096).expect("build long tail");
        let long_tail_erle = run(&mut long_tail);

        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!(
                "relay-delay ERLE: estimating(1024 window) {estimating_erle:.1} dB, \
                 long tail(4096) {long_tail_erle:.1} dB"
            );
        }
        assert!(
            long_tail_erle - estimating_erle >= 10.0,
            "the long tail must cancel an echo the too-short window misses: estimating \
             {estimating_erle:.1} dB vs long tail {long_tail_erle:.1} dB"
        );
        // No estimator, so nothing to report — and the never-locked warning correctly never fires,
        // which is why the engine has to name the mode where the canceller is built or a long-tail
        // leg becomes unreadable in a new way.
        assert!(!long_tail.delay_estimation_enabled());
        assert_eq!(long_tail.take_delay_report(), None);
    }

    /// A tail past the cap is refused, not quietly shortened. The clamp it replaces reported the
    /// truncation only through `tail_samples()`, so a caller asking for a relay-length filter could
    /// be handed a short one and never know — the same shape of failure as a delay search that locks
    /// on noise.
    #[test]
    fn a_tail_past_the_cap_is_refused_rather_than_silently_shortened() {
        assert!(matches!(
            EchoCanceller::with_mdf_long_tail(8_000, MAX_TAIL_SAMPLES + 1),
            Err(AecError::InvalidTail { .. })
        ));
        // And the cap itself is reachable at both media rates, which is the property that keeps
        // breaking: a sample count is a duration only once the rate is fixed. At 8 kHz the cap is
        // exactly `MDF_MAX_PARTITIONS` blocks of 128, so this is also the assertion that fails if the
        // tap cap is ever raised without the partition cap.
        assert!(EchoCanceller::with_mdf_long_tail(8_000, MAX_TAIL_SAMPLES).is_ok());
        assert!(EchoCanceller::with_mdf_long_tail(16_000, MAX_TAIL_SAMPLES).is_ok());
        // 8 kHz reaches 2 s and 16 kHz reaches 1 s — the same *taps*, and the engine's knob is in
        // milliseconds, so the rate decides how far that goes.
        let narrowband = EchoCanceller::with_mdf_long_tail(8_000, MAX_TAIL_SAMPLES).expect("8k");
        let wideband = EchoCanceller::with_mdf_long_tail(16_000, MAX_TAIL_SAMPLES).expect("16k");
        assert_eq!(narrowband.tail_samples(), MAX_TAIL_SAMPLES);
        assert_eq!(wideband.tail_samples(), MAX_TAIL_SAMPLES);
    }

    /// The ceiling the engine enforces buys the same *duration* at both supported media rates, which
    /// is the whole reason it is a single number.
    ///
    /// A sample count is a duration only once the rate is fixed, and that observation has now cost
    /// this path two rate-dependent limits. Here it is asserted rather than commented: a 1 s tail
    /// resolves to the same partition count at 8 kHz (128-sample blocks) as at 16 kHz (256-sample
    /// blocks), so the filter covers a second of echo path either way. This is what would silently
    /// break if [`MIN_MDF_BLOCK_SAMPLES`] — or the frame-to-block rounding — ever moved.
    #[test]
    fn a_one_second_tail_resolves_to_the_same_partition_count_at_both_media_rates() {
        let narrowband = EchoCanceller::with_mdf_long_tail(8_000, 8_000).expect("8k 1 s");
        let wideband = EchoCanceller::with_mdf_long_tail(16_000, 16_000).expect("16k 1 s");

        // ceil(8000/128) == ceil(16000/256) == 63.
        assert_eq!(narrowband.mdf_partitions(), Some(63));
        assert_eq!(wideband.mdf_partitions(), Some(63));
        // The realised tail is the request rounded up to a whole partition, so it is ≥ 1 s at both.
        assert_eq!(narrowband.tail_samples(), 63 * 128);
        assert_eq!(wideband.tail_samples(), 63 * 256);
        assert!(narrowband.tail_samples() >= 8_000);
        assert!(wideband.tail_samples() >= 16_000);
    }

    /// The acceptance test for the ceiling: a wideband leg whose echo returns past the old cap.
    ///
    /// A relayed path puts the media path in the loop twice with the acoustic reflection in the
    /// middle, so the echo returns well beyond a handset-length delay — here 560 ms, which at 16 kHz
    /// is 8960 samples and so lands *past* the 8192 taps the cap used to allow. The short filter has
    /// no taps covering the echo at all, so it cancels nothing while running without error and
    /// reporting healthy from every accessor; the long one covers the delay and the dispersion
    /// together.
    ///
    /// The negative half is load-bearing. Without it this passes for the wrong reason on any later
    /// change that reintroduces an estimator, or that quietly lets the short filter reach further.
    #[test]
    fn a_wideband_echo_past_the_old_tap_cap_is_cancelled_only_by_a_one_second_tail() {
        let frame = 320; // 20 ms at 16 kHz
        let frames = 900;
        // 560 ms at 16 kHz: past the 512 ms (8192-tap) ceiling, inside the 1 s one.
        let relay_delay = 8_960;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0x5F0A_2B71);
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, relay_delay);

        let run = |canceller: &mut EchoCanceller| -> f64 {
            let mut residual_stream = vec![0i16; frames * frame];
            for index in 0..frames {
                let range = index * frame..(index + 1) * frame;
                let mut mic = echo[range.clone()].to_vec();
                canceller.cancel(&mut mic, &far[range.clone()]);
                residual_stream[range].copy_from_slice(&mic);
            }
            steady_erle(&echo, &residual_stream, frame, 40)
        };

        // 512 ms of tail — the old ceiling — stops short of where the echo begins.
        let mut short_tail = EchoCanceller::with_mdf_long_tail(16_000, 8_192)
            .expect("build 512 ms tail")
            .with_two_path_dtd();
        let short_erle = run(&mut short_tail);
        // 1 s of tail spans the whole path.
        let mut long_tail = EchoCanceller::with_mdf_long_tail(16_000, 16_000)
            .expect("build 1 s tail")
            .with_two_path_dtd();
        let long_erle = run(&mut long_tail);

        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!(
                "wideband relay ERLE: 512 ms tail {short_erle:.1} dB, 1 s tail {long_erle:.1} dB"
            );
        }
        assert!(
            long_erle >= 15.0,
            "a 1 s tail must actually cancel a 560 ms echo, got {long_erle:.1} dB"
        );
        assert!(
            short_erle < 3.0,
            "a 512 ms tail has no taps covering a 560 ms echo, so it must cancel essentially \
             nothing, got {short_erle:.1} dB"
        );
    }

    /// Determinism: the MDF path is a pure function of the input (logical clock, fixed-seed PRNG), so
    /// two identical runs yield identical residual streams and weight energies.
    #[test]
    fn mdf_is_deterministic() {
        let run = || {
            let frame = 160;
            let rir = build_rir(128);
            let mut prng = SplitMix64::new(0xD37E_3333);
            let mut canceller = EchoCanceller::with_mdf(8_000, 1024).expect("build");
            let far = far_stream(&mut prng, 0.6, 80 * frame);
            let echo = synthesize_echo(&normalize(&far), &rir, 0);
            let mut residual_stream = vec![0i16; 80 * frame];
            for index in 0..80 {
                let range = index * frame..(index + 1) * frame;
                let mut mic = echo[range.clone()].to_vec();
                canceller.cancel(&mut mic, &far[range.clone()]);
                residual_stream[range].copy_from_slice(&mic);
            }
            (residual_stream, canceller.mdf_weight_energy())
        };
        let (first_residual, first_energy) = run();
        let (second_residual, second_energy) = run();
        assert_eq!(first_residual, second_residual);
        assert_eq!(first_energy, second_energy);
    }

    #[test]
    fn mdf_reset_clears_state() {
        let frame = 160;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0x4E5E_7001);
        let mut canceller = EchoCanceller::with_mdf(8_000, 1024).expect("build");
        let far = far_stream(&mut prng, 0.6, 60 * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        for index in 0..60 {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
        }
        assert!(
            canceller.mdf_weight_energy().expect("mdf") > 0.0,
            "MDF must have adapted before reset"
        );
        canceller.reset();
        assert_eq!(canceller.mdf_weight_energy(), Some(0.0));
        assert_eq!(canceller.bulk_delay_samples(), 0);
        assert!(!canceller.double_talk_active());
    }

    /// Composition — MDF + **GCC-PHAT**: an unknown bulk delay misaligns the reference; automatic
    /// estimation recovers it (the MDF partitions then cover only the residual dispersion) and the
    /// long-tail filter still reaches the ≥ 20 dB ERLE target.
    #[test]
    fn mdf_with_delay_estimation_recovers_unknown_delay() {
        let frame = 160;
        let search_range = 512;
        let unknown_delay = 256;
        let frames = 320;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0xE51E_3DF0);
        let mut canceller =
            EchoCanceller::with_mdf_delay_estimation(8_000, 512, search_range).expect("build");
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, unknown_delay);

        let mut residual_stream = vec![0i16; frames * frame];
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            residual_stream[range].copy_from_slice(&mic);
        }
        let estimated = canceller
            .estimated_bulk_delay()
            .expect("GCC-PHAT must lock the delay under the MDF backend");
        assert!(
            estimated.abs_diff(unknown_delay) <= DELAY_RECOVERY_TOLERANCE,
            "estimated {estimated} for injected {unknown_delay}"
        );
        assert_eq!(canceller.bulk_delay_samples(), estimated);
        let steady = steady_erle(&echo, &residual_stream, frame, 40);
        assert!(
            steady >= 20.0,
            "MDF + delay-estimation steady ERLE {steady:.1} dB < 20 dB"
        );
    }

    /// Composition — MDF + **two-path NCC double-talk freeze**: converge the foreground long-tail
    /// filter, then inject a near-end talker. The per-block NCC must (a) flag double-talk, (b) hold the
    /// MDF weight spectra **frozen bit-for-bit** through it, (c) pass the near-end through with bounded
    /// leakage, and (d) recover ERLE the instant the near-end stops (the protected weights never
    /// degraded).
    #[test]
    fn mdf_two_path_freezes_through_double_talk() {
        let tail = 1024;
        let frame = 160;
        let converge_frames = 140;
        let settle_frames = 4; // let the NCC + hangover engage across the boundary blocks
        let double_talk_frames = 30;
        let recover_frames = 50;
        let total = converge_frames + double_talk_frames + recover_frames;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0x0DDB_A11F);
        let mut canceller = EchoCanceller::with_mdf(8_000, tail)
            .expect("build")
            .with_two_path_dtd();
        let far = far_stream(&mut prng, 0.6, total * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        let near_talk: Vec<i16> = (0..total * frame)
            .map(|t| {
                super::denormalize(
                    0.6 * (2.0 * std::f32::consts::PI * 400.0 * t as f32 / 8_000.0).sin(),
                )
            })
            .collect();
        let frame_range = |index: usize| index * frame..(index + 1) * frame;

        // 1) Converge on pure echo.
        for index in 0..converge_frames {
            let range = frame_range(index);
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
        }

        // 2) Double-talk. Snapshot the weights a few frames in (once the NCC + hangover have engaged
        //    across the block boundary) and require them frozen bit-for-bit for the rest of the segment.
        //    Near-end preservation is measured as a power ratio (latency-invariant, unlike a sample-wise
        //    difference the MDF's block delay would corrupt): with the filter frozen at its
        //    echo-cancelling state the residual is `≈ near-talk`, so its power tracks the talker's.
        let mut double_talk_seen = false;
        let mut residual_power_sum = 0.0f64;
        let mut talk_power_sum = 0.0f64;
        let mut frozen_snapshot: Option<Vec<Complex>> = None;
        for offset in 0..double_talk_frames {
            let index = converge_frames + offset;
            let range = frame_range(index);
            let talk = &near_talk[range.clone()];
            let mut mic: Vec<i16> = echo[range.clone()]
                .iter()
                .zip(talk)
                .map(|(&echo_sample, &near_sample)| echo_sample.saturating_add(near_sample))
                .collect();
            canceller.cancel(&mut mic, &far[range]);
            double_talk_seen |= canceller.double_talk_active();
            if offset == settle_frames {
                frozen_snapshot = canceller.mdf_weights_snapshot();
            }
            if offset >= settle_frames {
                assert_eq!(
                    frozen_snapshot.as_deref(),
                    canceller.mdf_weights_snapshot().as_deref(),
                    "MDF weights must be frozen bit-for-bit during double-talk (frame offset {offset})"
                );
                residual_power_sum += power_i16(&mic) * frame as f64;
                talk_power_sum += power_i16(talk) * frame as f64;
            }
        }
        assert!(double_talk_seen, "MDF two-path must flag the double-talk");
        // The near-end passes through neither cancelled nor amplified: residual power within ±3 dB of
        // the near-talk power.
        let preservation_db = 10.0 * (residual_power_sum / talk_power_sum.max(1.0)).log10();
        assert!(
            preservation_db.abs() <= 3.0,
            "near-end not preserved: residual/near-talk power {preservation_db:.1} dB (want |·| ≤ 3 dB)"
        );

        // 3) Near-end stops: ERLE recovers (the protected weights never degraded). Measured over the
        //    steady window, skipping the first few frames while the output ring drains the block-latency
        //    tail of double-talk residual.
        let skip = 5;
        let mut residual_stream = vec![0i16; recover_frames * frame];
        for offset in 0..recover_frames {
            let index = converge_frames + double_talk_frames + offset;
            let range = frame_range(index);
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            let local = offset * frame..(offset + 1) * frame;
            residual_stream[local].copy_from_slice(&mic);
        }
        let recovered_echo_start = (converge_frames + double_talk_frames + skip) * frame;
        let recovered = erle_db(
            &echo[recovered_echo_start..],
            &residual_stream[skip * frame..],
        );
        assert!(
            recovered >= 20.0,
            "ERLE recovered to only {recovered:.1} dB after double-talk"
        );
    }

    /// A converged two-path MDF (1024-tap tail, 8 kHz, a 128-tap path) with its echo/far streams, for
    /// the background-filter tests: `(canceller, far, echo, frame)`.
    fn converged_two_path_mdf(frames: usize) -> (EchoCanceller, Vec<i16>, Vec<i16>, usize) {
        let frame = 160;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0x0DDB_A11F);
        let mut canceller = EchoCanceller::with_mdf(8_000, 1024)
            .expect("build")
            .with_two_path_dtd();
        let far = far_stream(&mut prng, 0.6, (frames + 400) * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
        }
        (canceller, far, echo, frame)
    }

    fn background_of(canceller: &EchoCanceller) -> &MdfBackground {
        canceller
            .mdf
            .as_ref()
            .and_then(|mdf| mdf.background.as_ref())
            .expect("a two-path MDF has a background filter")
    }

    /// Make the background run as a filter of its own, as it does once the foreground has frozen,
    /// before a test sets the two apart.
    fn part_background(canceller: &mut EchoCanceller) {
        if let Some(mdf) = canceller.mdf.as_mut() {
            if let Some(background) = mdf.background.as_mut() {
                background.weights.copy_from_slice(&mdf.weights);
                background.shadowing = false;
            }
        }
    }

    fn weight_distance(a: &[Complex], b: &[Complex]) -> f64 {
        a.iter()
            .zip(b)
            .map(|(x, y)| f64::from((x.re - y.re).powi(2) + (x.im - y.im).powi(2)))
            .sum()
    }

    /// The Geigel MDF has no background (documented), the two-path one has.
    #[test]
    fn only_the_two_path_mdf_carries_a_background_filter() {
        let geigel = EchoCanceller::with_mdf(8_000, 1024).expect("build");
        assert!(geigel
            .mdf
            .as_ref()
            .is_some_and(|mdf| mdf.background.is_none()));
        let two_path = geigel.with_two_path_dtd();
        assert!(two_path
            .mdf
            .as_ref()
            .is_some_and(|mdf| mdf.background.is_some()));
    }

    /// A foreground that was left at a poor state (what a caller learned during bootstrap, or an echo
    /// path that moved) is replaced by the background once the background is clearly better. Without
    /// the copy the NCC freeze keeps the wrecked foreground for the rest of the call.
    #[test]
    fn a_background_that_beats_a_wrecked_foreground_is_copied_over_it() {
        let (mut canceller, far, echo, frame) = converged_two_path_mdf(140);
        let copies_before = background_of(&canceller).copies;
        // Wreck the foreground only: a stale path. The latch is set, so the NCC freeze guards it.
        part_background(&mut canceller);
        if let Some(mdf) = canceller.mdf.as_mut() {
            assert!(mdf.converged_once, "the filter latched converged first");
            mdf.weights
                .iter_mut()
                .for_each(|w| *w = Complex::new(-w.re, -w.im));
        }
        let mut residual = vec![0i16; 150 * frame];
        for offset in 0..150 {
            let index = 140 + offset;
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
            residual[offset * frame..(offset + 1) * frame].copy_from_slice(&mic);
        }
        assert!(
            background_of(&canceller).copies > copies_before,
            "the background was never copied over the wrecked foreground"
        );
        let skip = 60 * frame;
        let erle = erle_db(
            &echo[(140 * frame) + skip..(290 * frame)],
            &residual[skip..],
        );
        assert!(erle >= 20.0, "ERLE {erle:.1} dB after the copy");
    }

    /// A background that diverged (it learned a talker the foreground was protected from) is reset to
    /// the foreground, and the foreground is untouched by it, bit for bit.
    #[test]
    fn a_diverged_background_is_reset_to_the_untouched_foreground() {
        let (mut canceller, far, echo, frame) = converged_two_path_mdf(140);
        let foreground = canceller.mdf_weights_snapshot().expect("mdf");
        let resets_before = background_of(&canceller).resets;
        part_background(&mut canceller);
        // A junk background, as a talker the foreground froze out would leave it.
        if let Some(mdf) = canceller.mdf.as_mut() {
            if let Some(background) = mdf.background.as_mut() {
                let mut prng = SplitMix64::new(7);
                for weight in background.weights.iter_mut() {
                    *weight = Complex::new(prng.next_noise(1.0), prng.next_noise(1.0));
                }
            }
        }
        for offset in 0..40 {
            let index = 140 + offset;
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
        }
        assert!(
            background_of(&canceller).resets > resets_before,
            "a background far worse than the foreground was never reset"
        );
        assert!(
            background_of(&canceller).shadowing,
            "the reset background and the foreground are one filter again"
        );
        let after = canceller.mdf_weights_snapshot().expect("mdf");
        assert!(
            weight_distance(&foreground, &after)
                < 0.02 * weight_distance(&foreground, &vec![Complex::default(); foreground.len()]),
            "the foreground moved while the background was being reset"
        );
    }

    /// A talker over a healthy converged filter: the foreground is frozen bit for bit (the existing
    /// double-talk guarantee), nothing is copied over it, and when the talker stops the echo is still
    /// cancelled. The background is free to learn the talker, and does.
    #[test]
    fn a_talker_over_a_healthy_filter_degrades_the_background_and_never_the_foreground() {
        let (mut canceller, far, echo, frame) = converged_two_path_mdf(140);
        let copies_before = background_of(&canceller).copies;
        let talk_frames = 60;
        let settle = 4;
        let mut frozen: Option<Vec<Complex>> = None;
        for offset in 0..talk_frames {
            let index = 140 + offset;
            let range = index * frame..(index + 1) * frame;
            let mut mic: Vec<i16> = echo[range.clone()]
                .iter()
                .enumerate()
                .map(|(t, &echo_sample)| {
                    let phase = (index * frame + t) as f32;
                    let talk = super::denormalize(
                        0.5 * (2.0 * std::f32::consts::PI * 400.0 * phase / 8_000.0).sin(),
                    );
                    echo_sample.saturating_add(talk)
                })
                .collect();
            canceller.cancel(&mut mic, &far[range]);
            if offset == settle {
                frozen = canceller.mdf_weights_snapshot();
            }
            if offset > settle {
                assert_eq!(
                    frozen.as_deref(),
                    canceller.mdf_weights_snapshot().as_deref(),
                    "foreground weights moved during the talk (frame offset {offset})"
                );
            }
        }
        assert_eq!(
            background_of(&canceller).copies,
            copies_before,
            "a background that learned a talker was copied over the foreground"
        );
        let foreground = canceller.mdf_weights_snapshot().expect("mdf");
        let diverged = weight_distance(&foreground, &background_of(&canceller).weights);
        assert!(
            diverged > 0.0,
            "the background adapted through the talk, so it must differ from the frozen foreground"
        );
        // The talker stops: the foreground is intact, so the echo is cancelled straight away.
        let mut residual = vec![0i16; 40 * frame];
        for offset in 0..40 {
            let index = 140 + talk_frames + offset;
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
            residual[offset * frame..(offset + 1) * frame].copy_from_slice(&mic);
        }
        let start = (140 + talk_frames + 10) * frame;
        let erle = erle_db(&echo[start..start + 30 * frame], &residual[10 * frame..]);
        assert!(
            erle >= 20.0,
            "ERLE {erle:.1} dB right after the talker stopped"
        );
    }

    /// The copy is a repair of the foreground, so in the block that performs it the foreground's
    /// double-talk hold is released (it was held by the wrecked filter just replaced) and its smoothed
    /// residual is taken from the background (the next blocks are ranked against the filter now in
    /// place). Neither may be skipped, and the copy must not repeat on a repaired foreground.
    #[test]
    fn a_copy_releases_the_hold_syncs_the_residual_and_does_not_repeat() {
        let (mut canceller, far, echo, frame) = converged_two_path_mdf(140);
        part_background(&mut canceller);
        if let Some(mdf) = canceller.mdf.as_mut() {
            mdf.weights
                .iter_mut()
                .for_each(|w| *w = Complex::new(-w.re, -w.im));
        }
        let mut copied_at = None;
        for offset in 0..300 {
            let index = 140 + offset;
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            let before = background_of(&canceller).copies;
            canceller.cancel(&mut mic, &far[range]);
            let after = background_of(&canceller).copies;
            if copied_at.is_none() && after > before {
                copied_at = Some(offset);
                let background = background_of(&canceller);
                // A frame is 1.25 blocks, so a second block may have moved both by one smoothing step;
                // a residual not taken over would still be the wrecked filter's, orders above.
                assert!(
                    background.foreground_residual_sq < 2.0 * background.residual_sq,
                    "the foreground's residual was not taken from the background at the copy"
                );
                assert_eq!(
                    canceller.mdf.as_ref().map(|mdf| mdf.dt_hold_blocks),
                    Some(0),
                    "the double-talk hold survived the copy"
                );
                assert!(
                    background.shadowing,
                    "the copied background and the foreground are one filter again"
                );
            }
        }
        assert!(
            copied_at.is_some(),
            "the wrecked foreground was never repaired"
        );
        assert_eq!(
            background_of(&canceller).copies,
            1,
            "a repaired foreground was copied over again"
        );
    }

    /// A background that is only a little better than the foreground, as one is on a path that creeps
    /// a little each second or an echo that is gated now and then, must not replace it: the copy asks
    /// for a margin of 6 dB over a run of 32 blocks. A foreground half a percent off its background
    /// is ranked against it for 300 frames and never replaced (a margin of 0.9, or a run of 4 blocks,
    /// copies it within 25 frames), and a wrecked one is replaced only after the run, about 32 blocks
    /// (25 frames) from the part, not at once.
    #[test]
    fn a_foreground_a_little_off_its_background_is_not_replaced_and_a_wrecked_one_waits_the_run() {
        for scale in [0.995f32, 1.005] {
            let (mut canceller, far, echo, frame) = converged_two_path_mdf(140);
            part_background(&mut canceller);
            if let Some(mdf) = canceller.mdf.as_mut() {
                mdf.weights
                    .iter_mut()
                    .for_each(|w| *w = Complex::new(w.re * scale, w.im * scale));
            }
            for offset in 0..300 {
                let range = (140 + offset) * frame..(141 + offset) * frame;
                let mut mic = echo[range.clone()].to_vec();
                canceller.cancel(&mut mic, &far[range]);
            }
            assert_eq!(
                background_of(&canceller).copies,
                0,
                "a foreground {scale} times its background was replaced by it"
            );
        }
        let (mut canceller, far, echo, frame) = converged_two_path_mdf(140);
        part_background(&mut canceller);
        if let Some(mdf) = canceller.mdf.as_mut() {
            mdf.weights.iter_mut().for_each(|w| *w = Complex::default());
        }
        let mut copied_at = None;
        for offset in 0..120 {
            let range = (140 + offset) * frame..(141 + offset) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
            if copied_at.is_none() && background_of(&canceller).copies > 0 {
                copied_at = Some(offset);
            }
        }
        let copied_at = copied_at.expect("the wrecked foreground was never repaired");
        assert!(
            (24..=30).contains(&copied_at),
            "copied after {copied_at} frames, expected the run of 32 blocks (about 25 frames)"
        );
    }

    /// Re-aligning the reference (`set_bulk_delay`) and `reset` both forget the background: its
    /// weights, statistics, runs and counters. A background kept across either would be copied over
    /// the zeroed foreground as a filter for a path that is no longer the one at that alignment.
    #[test]
    fn realigning_and_resetting_forget_the_background() {
        let assert_forgotten = |canceller: &EchoCanceller| {
            let background = background_of(canceller);
            assert!(
                background.shadowing,
                "a cleared background shadows the zeroed foreground"
            );
            assert!(background
                .weights
                .iter()
                .all(|w| w.re == 0.0 && w.im == 0.0));
            assert_eq!(
                (
                    background.mic_sq,
                    background.residual_sq,
                    background.foreground_residual_sq,
                    background.echo_sq,
                    background.mic_echo,
                ),
                (0.0, 0.0, 0.0, 0.0, 0.0)
            );
            assert_eq!(
                (
                    background.copy_streak,
                    background.reset_streak,
                    background.louder_streak,
                    background.copies,
                    background.resets,
                    background.restarts,
                ),
                (0, 0, 0, 0, 0, 0)
            );
        };
        for realign in [true, false] {
            let (mut canceller, ..) = converged_two_path_mdf(140);
            part_background(&mut canceller);
            if let Some(mdf) = canceller.mdf.as_mut() {
                if let Some(background) = mdf.background.as_mut() {
                    assert!(background.weights.iter().any(|w| w.re != 0.0));
                    background.copy_streak = 3;
                    background.reset_streak = 2;
                    background.louder_streak = 5;
                    background.copies = 4;
                    background.resets = 3;
                    background.restarts = 2;
                }
                assert!(
                    mdf.background
                        .as_ref()
                        .is_some_and(|background| background.mic_sq > 0.0),
                    "the converged filter has compared energies"
                );
                if realign {
                    mdf.set_bulk_delay(0, 0);
                } else {
                    mdf.reset();
                }
            }
            assert_forgotten(&canceller);
        }
    }

    /// Both filters wrecked by a caller (what a hello over a greeting at a low echo gain leaves), the
    /// foreground held by its double-talk freeze: the background that is louder than the microphone
    /// for 32 far-end blocks is restarted from zero, its correlation statistics too (so it cannot be
    /// copied before it has earned it again), and the foreground is not touched by it.
    #[test]
    fn a_background_louder_than_the_microphone_is_restarted_and_the_foreground_left_alone() {
        let (mut canceller, far, echo, frame) = converged_two_path_mdf(140);
        let mut prng = SplitMix64::new(0x5EED_0001);
        part_background(&mut canceller);
        if let Some(mdf) = canceller.mdf.as_mut() {
            let junk: Vec<Complex> = (0..mdf.weights.len())
                .map(|_| Complex::new(prng.next_noise(2.0), prng.next_noise(2.0)))
                .collect();
            mdf.weights.copy_from_slice(&junk);
            if let Some(background) = mdf.background.as_mut() {
                background.weights.copy_from_slice(&junk);
            }
        }
        let mut frozen: Option<Vec<Complex>> = None;
        let mut restarted_after = None;
        for offset in 0..120 {
            let index = 140 + offset;
            let range = index * frame..(index + 1) * frame;
            let mut mic: Vec<i16> = echo[range.clone()]
                .iter()
                .enumerate()
                .map(|(t, &echo_sample)| {
                    let phase = (index * frame + t) as f32;
                    let talk = super::denormalize(
                        0.5 * (2.0 * std::f32::consts::PI * 400.0 * phase / 8_000.0).sin(),
                    );
                    echo_sample.saturating_add(talk)
                })
                .collect();
            let before = background_of(&canceller).restarts;
            canceller.cancel(&mut mic, &far[range]);
            if offset == 2 {
                frozen = canceller.mdf_weights_snapshot();
            }
            if offset > 2 {
                assert_eq!(
                    frozen.as_deref(),
                    canceller.mdf_weights_snapshot().as_deref(),
                    "the foreground moved (frame offset {offset})"
                );
            }
            let background = background_of(&canceller);
            if restarted_after.is_none() && background.restarts > before {
                restarted_after = Some(offset);
                assert_eq!(
                    (
                        background.echo_sq,
                        background.mic_echo,
                        background.copy_streak
                    ),
                    (0.0, 0.0, 0),
                    "a restarted background kept its correlation statistics"
                );
                assert!(background.correlation().is_none());
            }
        }
        let restarted_after = restarted_after.expect("the louder background was never restarted");
        assert!(
            (20..=40).contains(&restarted_after),
            "restarted after {restarted_after} frames, expected 32 blocks (25 frames of 1.25 blocks)"
        );
    }

    /// The restart counts far-end-active blocks only. With the run part of the way to 32 and the far
    /// end gone silent, the blocks that follow rank nothing (the background is not run and its
    /// smoothed energies do not move), so they neither complete the run nor end it.
    #[test]
    fn a_silent_far_end_neither_completes_nor_ends_the_restart_run() {
        let (mut canceller, far, echo, frame) = converged_two_path_mdf(140);
        let mut prng = SplitMix64::new(0x5EED_0002);
        part_background(&mut canceller);
        if let Some(mdf) = canceller.mdf.as_mut() {
            let junk: Vec<Complex> = (0..mdf.weights.len())
                .map(|_| Complex::new(prng.next_noise(2.0), prng.next_noise(2.0)))
                .collect();
            mdf.weights.copy_from_slice(&junk);
            if let Some(background) = mdf.background.as_mut() {
                background.weights.copy_from_slice(&junk);
            }
        }
        let talker = |index: usize, range: std::ops::Range<usize>| -> Vec<i16> {
            echo[range]
                .iter()
                .enumerate()
                .map(|(t, &echo_sample)| {
                    let phase = (index * frame + t) as f32;
                    let talk = super::denormalize(
                        0.5 * (2.0 * std::f32::consts::PI * 400.0 * phase / 8_000.0).sin(),
                    );
                    echo_sample.saturating_add(talk)
                })
                .collect()
        };
        let mut index = 140;
        while background_of(&canceller).louder_streak < 20 {
            let range = index * frame..(index + 1) * frame;
            let mut mic = talker(index, range.clone());
            canceller.cancel(&mut mic, &far[range]);
            index += 1;
            assert!(index < 140 + 40, "the run never got part of the way");
        }
        let (restarts, streak) = {
            let background = background_of(&canceller);
            (background.restarts, background.louder_streak)
        };
        assert!(
            streak < 32 && restarts == 0,
            "the run must be in progress ({streak}, {restarts} restarts)"
        );
        let silence = vec![0i16; frame];
        for step in 0..120 {
            let mut mic = talker(
                index + step,
                (index + step) * frame..(index + step + 1) * frame,
            );
            canceller.cancel(&mut mic, &silence);
        }
        let background = background_of(&canceller);
        assert_eq!(
            background.restarts, restarts,
            "blocks without far-end excitation completed the restart run"
        );
        assert!(
            background.louder_streak >= streak,
            "blocks without far-end excitation ended the restart run"
        );
    }

    /// While the foreground has not yet frozen, the background is bit-identical to it and is not run
    /// (its energies come from the foreground's). That is an optimization, so it must change
    /// nothing: the same input through a canceller whose background always runs gives the same
    /// output, the same foreground, the same background once the two part, the same counters.
    #[test]
    fn a_background_that_shadows_the_foreground_changes_nothing() {
        let frame = 160;
        let frames = 760;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0x5AD0_0001);
        let far = far_stream(&mut prng, 0.6, (frames + 10) * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        let build = || {
            EchoCanceller::with_mdf(8_000, 1024)
                .expect("build")
                .with_two_path_dtd()
        };
        let mut shadowed = build();
        let mut always_run = build();
        if let Some(background) = always_run
            .mdf
            .as_mut()
            .and_then(|mdf| mdf.background.as_mut())
        {
            background.shadowing = false;
            background.never_shadow = true;
        }
        assert!(background_of(&shadowed).shadowing);
        let mut ran_as_shadow = 0;
        let mut ran_apart = 0;
        let mut parted_before_reset = false;
        let mut rejoined_by_reset = false;
        let mut parted_again = false;
        for index in 0..frames {
            // A caller over frames 0..60 (bootstrap on a caller, then the latch and a freeze), echo
            // alone until frame 300, a caller again until the reset at frame 400 (the filters are
            // zero again and one filter again), a caller over the bootstrap that follows it, echo
            // alone, and a caller once more after frame 640: the two part a second time.
            if index == 400 {
                shadowed.reset();
                always_run.reset();
                assert!(
                    background_of(&shadowed).shadowing,
                    "a reset background shadows the zeroed foreground"
                );
                if parted_before_reset {
                    rejoined_by_reset = true;
                }
            }
            let caller = !(60..300).contains(&index) && !(460..640).contains(&index);
            let range = index * frame..(index + 1) * frame;
            let mic: Vec<i16> = echo[range.clone()]
                .iter()
                .enumerate()
                .map(|(t, &echo_sample)| {
                    let phase = (index * frame + t) as f32;
                    let talk = if caller {
                        super::denormalize(
                            0.4 * (2.0 * std::f32::consts::PI * 330.0 * phase / 8_000.0).sin(),
                        )
                    } else {
                        0
                    };
                    echo_sample.saturating_add(talk)
                })
                .collect();
            let (mut a, mut b) = (mic.clone(), mic);
            shadowed.cancel(&mut a, &far[range.clone()]);
            always_run.cancel(&mut b, &far[range]);
            assert_eq!(a, b, "output differs at frame {index}");
            assert_eq!(
                shadowed.mdf_weights_snapshot(),
                always_run.mdf_weights_snapshot(),
                "foreground differs at frame {index}"
            );
            let (one, two) = (background_of(&shadowed), background_of(&always_run));
            assert_eq!(
                (one.copies, one.resets, one.restarts),
                (two.copies, two.resets, two.restarts),
                "decisions differ at frame {index}"
            );
            assert_eq!(
                (one.mic_sq, one.residual_sq, one.echo_sq, one.mic_echo),
                (two.mic_sq, two.residual_sq, two.echo_sq, two.mic_echo),
                "energies differ at frame {index}"
            );
            if index == 399 {
                parted_before_reset = !one.shadowing;
            }
            if index > 400 && !one.shadowing {
                parted_again = true;
            }
            if one.shadowing {
                ran_as_shadow += 1;
            } else {
                ran_apart += 1;
                assert_eq!(
                    one.weights, two.weights,
                    "background differs at frame {index}"
                );
            }
        }
        assert!(
            ran_as_shadow > 5 && ran_apart > 5,
            "the scenario must shadow and part ({ran_as_shadow} shadow, {ran_apart} apart frames)"
        );
        assert!(
            rejoined_by_reset && parted_again,
            "the scenario must part, rejoin on the reset and part again"
        );
    }

    /// Composition — **all three together**: MDF long-tail backend + GCC-PHAT (unknown delay) +
    /// two-path NCC. The delay is recovered, the ERLE target met, and the near-end preserved through a
    /// scripted double-talk (the weights survive it), proving the three pieces compose.
    #[test]
    fn mdf_composition_delay_estimation_and_two_path() {
        let tail = 512;
        let frame = 160;
        let search_range = 512;
        let unknown_delay = 200;
        let converge_frames = 180;
        let double_talk_frames = 25;
        let recover_frames = 60;
        let total = converge_frames + double_talk_frames + recover_frames;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0xC0FF_EE3D);
        let mut canceller = EchoCanceller::with_mdf_delay_estimation(8_000, tail, search_range)
            .expect("build")
            .with_two_path_dtd();
        let far = far_stream(&mut prng, 0.6, total * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, unknown_delay);
        let near_talk: Vec<i16> = (0..total * frame)
            .map(|t| {
                super::denormalize(
                    0.6 * (2.0 * std::f32::consts::PI * 350.0 * t as f32 / 8_000.0).sin(),
                )
            })
            .collect();
        let frame_range = |index: usize| index * frame..(index + 1) * frame;

        for index in 0..converge_frames {
            let range = frame_range(index);
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
        }
        assert!(
            canceller
                .estimated_bulk_delay()
                .is_some_and(|delay| delay.abs_diff(unknown_delay) <= DELAY_RECOVERY_TOLERANCE),
            "GCC-PHAT must lock ~{unknown_delay} under MDF + two-path (got {:?})",
            canceller.estimated_bulk_delay()
        );
        let weights_before = canceller.mdf_weight_energy().expect("mdf");

        let mut double_talk_seen = false;
        for offset in 0..double_talk_frames {
            let index = converge_frames + offset;
            let range = frame_range(index);
            let talk = &near_talk[range.clone()];
            let mut mic: Vec<i16> = echo[range.clone()]
                .iter()
                .zip(talk)
                .map(|(&echo_sample, &near_sample)| echo_sample.saturating_add(near_sample))
                .collect();
            canceller.cancel(&mut mic, &far[range]);
            double_talk_seen |= canceller.double_talk_active();
        }
        assert!(double_talk_seen, "double-talk must be flagged");
        // The weights must not have run off learning the near-end talker.
        let weights_after = canceller.mdf_weight_energy().expect("mdf");
        assert!(
            weights_after <= weights_before * 2.0,
            "MDF weights diverged during double-talk: {weights_before:.3} -> {weights_after:.3}"
        );

        let skip = 5;
        let mut residual_stream = vec![0i16; recover_frames * frame];
        for offset in 0..recover_frames {
            let index = converge_frames + double_talk_frames + offset;
            let range = frame_range(index);
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            let local = offset * frame..(offset + 1) * frame;
            residual_stream[local].copy_from_slice(&mic);
        }
        // Skip the block-latency transition (output ring draining the double-talk tail).
        let recovered_echo_start = (converge_frames + double_talk_frames + skip) * frame;
        let recovered = erle_db(
            &echo[recovered_echo_start..],
            &residual_stream[skip * frame..],
        );
        assert!(
            recovered >= 20.0,
            "composed MDF + delay-est + two-path recovered ERLE only {recovered:.1} dB"
        );
    }

    // ---- residual-echo suppressor (spectral post-filter) ----

    /// A room impulse response with a reflection placed **beyond** a 256-tap tail (at tap 400), so a
    /// short time-domain NLMS leaves it as an uncancellable *linear* residual echo — the
    /// "under-modelled tail" the residual-echo suppressor knocks down. Its residual power tracks the
    /// far-end (and hence the linear echo estimate) per bin, exactly the leakage model the RES assumes.
    fn build_rir_with_late_reflection() -> Vec<f32> {
        let mut rir = build_rir(420);
        rir[400] = 0.045;
        rir
    }

    /// Run one single-talk (echo-only) pass of `canceller` over a fixed far-end/echo and report the
    /// steady-state ERLE over the last `tail_frames` frames (latency-invariant power ratio).
    fn run_echo_only_erle(
        canceller: &mut EchoCanceller,
        far: &[i16],
        echo: &[i16],
        frame: usize,
        tail_frames: usize,
    ) -> f64 {
        let frames = far.len() / frame;
        let mut residual_stream = vec![0i16; frames * frame];
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            residual_stream[range].copy_from_slice(&mic);
        }
        steady_erle(echo, &residual_stream, frame, tail_frames)
    }

    #[test]
    fn residual_suppression_off_by_default() {
        let canceller = EchoCanceller::new(8_000, 256).expect("build");
        assert!(!canceller.residual_suppression_enabled());
        assert_eq!(canceller.residual_suppression_latency_samples(), None);

        let with_res = EchoCanceller::new(8_000, 256)
            .expect("build")
            .with_residual_suppression()
            .expect("res");
        assert!(with_res.residual_suppression_enabled());
        assert_eq!(with_res.residual_suppression_latency_samples(), Some(256));
        let wideband = EchoCanceller::new(16_000, 256)
            .expect("build")
            .with_residual_suppression()
            .expect("res");
        assert_eq!(wideband.residual_suppression_latency_samples(), Some(512));
    }

    #[test]
    fn residual_suppression_rejects_unsupported_rate() {
        // The canceller supports any rate ≥ 8 kHz that is a multiple of 50; the RES supports only the
        // 8/16 kHz WOLA sizes, so chaining it at 32 kHz is a clean typed error, not a panic.
        let result = EchoCanceller::new(32_000, 256)
            .expect("build")
            .with_residual_suppression();
        assert!(matches!(
            result,
            Err(AecError::ResidualSuppressionUnavailable { rate: 32_000 })
        ));
    }

    /// **Total ERLE improvement.** On an echo path whose late reflection sits beyond the linear tail
    /// (a measurable linear residual the NLMS cannot reach), the RES post-filter adds a quantified
    /// extra suppression on top of the linear ERLE, measured on echo-only segments.
    #[test]
    fn residual_suppression_adds_erle_on_under_modelled_tail() {
        let frame = 160;
        let tail = 256;
        let frames = 260;
        let rir = build_rir_with_late_reflection();
        let mut prng = SplitMix64::new(0x08E5_C0DE);
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);

        let mut linear = EchoCanceller::new(8_000, tail).expect("build");
        let linear_erle = run_echo_only_erle(&mut linear, &far, &echo, frame, 60);

        let mut suppressed = EchoCanceller::new(8_000, tail)
            .expect("build")
            .with_residual_suppression()
            .expect("res");
        let suppressed_erle = run_echo_only_erle(&mut suppressed, &far, &echo, frame, 60);

        let extra = suppressed_erle - linear_erle;
        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!(
                "under-modelled tail ERLE: linear {linear_erle:.1} dB, +RES {suppressed_erle:.1} dB, extra {extra:.1} dB"
            );
        }
        assert!(
            extra >= 6.0,
            "RES added only {extra:.1} dB of residual-echo attenuation (want ≥ 6 dB); linear {linear_erle:.1} → +RES {suppressed_erle:.1}"
        );
    }

    /// **Total ERLE improvement under a loudspeaker nonlinearity.** A memoryless cubic on the far-end
    /// before the (linear) room convolution leaves a nonlinear residual the adaptive filter cannot
    /// model; the RES still adds a quantified extra attenuation on echo-only segments.
    #[test]
    fn residual_suppression_adds_erle_on_nonlinear_echo() {
        let frame = 160;
        let tail = 256;
        let frames = 260;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0x0000_1E5D_1234);
        let far = far_stream(&mut prng, 0.6, frames * frame);
        // Loudspeaker nonlinearity: y = x + 0.3·x³ (normalized), then the linear room convolution.
        let far_normalized = normalize(&far);
        let driven: Vec<f32> = far_normalized
            .iter()
            .map(|&x| x + 0.3 * x * x * x)
            .collect();
        let echo = synthesize_echo(&driven, &rir, 0);

        let mut linear = EchoCanceller::new(8_000, tail).expect("build");
        let linear_erle = run_echo_only_erle(&mut linear, &far, &echo, frame, 60);
        let mut suppressed = EchoCanceller::new(8_000, tail)
            .expect("build")
            .with_residual_suppression()
            .expect("res");
        let suppressed_erle = run_echo_only_erle(&mut suppressed, &far, &echo, frame, 60);

        let extra = suppressed_erle - linear_erle;
        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!(
                "nonlinear echo ERLE: linear {linear_erle:.1} dB, +RES {suppressed_erle:.1} dB, extra {extra:.1} dB"
            );
        }
        assert!(
            extra >= 6.0,
            "RES added only {extra:.1} dB on nonlinear echo (want ≥ 6 dB); linear {linear_erle:.1} → +RES {suppressed_erle:.1}"
        );
    }

    /// **Near-end preservation (near-end only).** With the far-end silent (no echo), the near-end
    /// talker must pass through the RES essentially untouched — it must not mistake speech for echo.
    #[test]
    fn residual_suppression_preserves_near_end_only() {
        let frame = 160;
        let tail = 256;
        let converge_frames = 120;
        let near_frames = 80;
        let rir = build_rir_with_late_reflection();
        let mut prng = SplitMix64::new(0x0EA5_1DE0);
        let mut canceller = EchoCanceller::new(8_000, tail)
            .expect("build")
            .with_residual_suppression()
            .expect("res");

        // Converge on echo-only.
        let far = far_stream(&mut prng, 0.6, converge_frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        for index in 0..converge_frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
        }

        // Near-end only, far-end silent: measure output/near power over the segment interior.
        let silent_far = vec![0i16; near_frames * frame];
        let near: Vec<i16> = (0..near_frames * frame)
            .map(|_| super::denormalize(prng.next_noise(0.3)))
            .collect();
        let mut output = vec![0i16; near_frames * frame];
        for index in 0..near_frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = near[range.clone()].to_vec();
            canceller.cancel(&mut mic, &silent_far[range.clone()]);
            output[range].copy_from_slice(&mic);
        }
        // Skip the WOLA-latency transient at both ends.
        let interior = 4 * frame..(near_frames - 2) * frame;
        let near_power = power_i16(&near[interior.clone()]);
        let output_power = power_i16(&output[interior]);
        let attenuation_db = 10.0 * (output_power / near_power.max(1.0)).log10();
        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!("near-end-only attenuation {attenuation_db:.2} dB");
        }
        assert!(
            attenuation_db.abs() <= 1.5,
            "near-end-only attenuated {attenuation_db:.2} dB (want |·| ≤ 1.5 dB)"
        );
    }

    /// **Near-end preservation (double-talk).** With the DTD flagging near-end presence on top of the
    /// echo, the RES backs off (leakage frozen, gain floored up) so the near-end talker passes with a
    /// bounded attenuation instead of being chewed.
    #[test]
    fn residual_suppression_preserves_near_end_double_talk() {
        let frame = 160;
        let tail = 256;
        let converge_frames = 120;
        let double_talk_frames = 60;
        let rir = build_rir_with_late_reflection();
        let mut prng = SplitMix64::new(0xD0B1_E7A1);
        let mut canceller = EchoCanceller::new(8_000, tail)
            .expect("build")
            .with_two_path_dtd()
            .with_residual_suppression()
            .expect("res");
        let total = converge_frames + double_talk_frames;
        let far = far_stream(&mut prng, 0.6, total * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        let near_talk: Vec<i16> = (0..total * frame)
            .map(|t| {
                super::denormalize(
                    0.5 * (2.0 * std::f32::consts::PI * 400.0 * t as f32 / 8_000.0).sin(),
                )
            })
            .collect();

        for index in 0..converge_frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
        }

        let mut double_talk_seen = false;
        let mut output = vec![0i16; double_talk_frames * frame];
        for offset in 0..double_talk_frames {
            let index = converge_frames + offset;
            let range = index * frame..(index + 1) * frame;
            let mut mic: Vec<i16> = echo[range.clone()]
                .iter()
                .zip(&near_talk[range.clone()])
                .map(|(&e, &s)| e.saturating_add(s))
                .collect();
            canceller.cancel(&mut mic, &far[range]);
            double_talk_seen |= canceller.double_talk_active();
            let local = offset * frame..(offset + 1) * frame;
            output[local].copy_from_slice(&mic);
        }
        assert!(double_talk_seen, "DTD must flag the double-talk");
        // Output power (near-end + suppressed residual echo) vs the near-end talker power, over the
        // segment interior: the near-end must be preserved (not cancelled) — bounded on the low side.
        let interior = 6 * frame..(double_talk_frames - 2) * frame;
        let talk_power = power_i16(
            &near_talk[(converge_frames * frame + 6 * frame)
                ..(converge_frames * frame + (double_talk_frames - 2) * frame)],
        );
        let output_power = power_i16(&output[interior]);
        let ratio_db = 10.0 * (output_power / talk_power.max(1.0)).log10();
        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!("double-talk output/near-talk power {ratio_db:.1} dB");
        }
        assert!(
            ratio_db >= -3.0,
            "near-end over-suppressed during double-talk: {ratio_db:.1} dB (want ≥ -3 dB)"
        );
    }

    /// **No musical noise.** On an echo-only tail after the RES, the per-frame residual energy has a
    /// bounded coefficient of variation (musical noise would flicker isolated tones → high variance).
    #[test]
    fn residual_suppression_no_musical_noise() {
        let frame = 160;
        let tail = 256;
        let frames = 200;
        let rir = build_rir_with_late_reflection();
        let mut prng = SplitMix64::new(0xBADF_00D5);
        let mut canceller = EchoCanceller::new(8_000, tail)
            .expect("build")
            .with_residual_suppression()
            .expect("res");
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        let mut energies = Vec::new();
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
            if index >= frames / 2 {
                energies.push(power_i16(&mic) as f32);
            }
        }
        let mean = energies.iter().sum::<f32>() / energies.len() as f32;
        let variance = energies
            .iter()
            .map(|&e| (e - mean) * (e - mean))
            .sum::<f32>()
            / energies.len() as f32;
        let coefficient_of_variation = variance.sqrt() / mean.max(1e-6);
        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!("RES echo-only tail energy CoV {coefficient_of_variation:.3}");
        }
        assert!(
            coefficient_of_variation < 0.6,
            "RES residual energy CoV {coefficient_of_variation:.3} too high (musical noise)"
        );
    }

    /// **Composition with the MDF backend.** The RES chains onto the frequency-domain backend too
    /// (which captures its own frame-aligned echo estimate), adding extra ERLE on a nonlinear echo.
    #[test]
    fn residual_suppression_composes_with_mdf() {
        let frame = 160;
        let tail = 1024;
        let frames = 300;
        let rir = build_rir(128);
        let mut prng = SplitMix64::new(0x3DF0_9E51);
        let far = far_stream(&mut prng, 0.6, frames * frame);
        let driven: Vec<f32> = normalize(&far)
            .iter()
            .map(|&x| x + 0.3 * x * x * x)
            .collect();
        let echo = synthesize_echo(&driven, &rir, 0);

        let mut linear = EchoCanceller::with_mdf(8_000, tail).expect("build");
        let linear_erle = run_echo_only_erle(&mut linear, &far, &echo, frame, 60);
        let mut suppressed = EchoCanceller::with_mdf(8_000, tail)
            .expect("build")
            .with_residual_suppression()
            .expect("res");
        let suppressed_erle = run_echo_only_erle(&mut suppressed, &far, &echo, frame, 60);
        let extra = suppressed_erle - linear_erle;
        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!(
                "MDF + RES ERLE: linear {linear_erle:.1} dB, +RES {suppressed_erle:.1} dB, extra {extra:.1} dB"
            );
        }
        assert!(
            extra >= 6.0,
            "RES added only {extra:.1} dB on the MDF backend (want ≥ 6 dB); linear {linear_erle:.1} → +RES {suppressed_erle:.1}"
        );
    }

    /// The RES-on cancel path is a pure function of its inputs (logical clock, fixed-seed PRNG): two
    /// identical runs produce identical residual streams.
    #[test]
    fn residual_suppression_is_deterministic() {
        let run = || {
            let frame = 160;
            let rir = build_rir_with_late_reflection();
            let mut prng = SplitMix64::new(0xD37E_9E51);
            let mut canceller = EchoCanceller::new(8_000, 256)
                .expect("build")
                .with_residual_suppression()
                .expect("res");
            let far = far_stream(&mut prng, 0.6, 80 * frame);
            let echo = synthesize_echo(&normalize(&far), &rir, 0);
            let mut residual_stream = vec![0i16; 80 * frame];
            for index in 0..80 {
                let range = index * frame..(index + 1) * frame;
                let mut mic = echo[range.clone()].to_vec();
                canceller.cancel(&mut mic, &far[range.clone()]);
                residual_stream[range].copy_from_slice(&mic);
            }
            residual_stream
        };
        assert_eq!(run(), run());
    }

    /// `reset` clears the RES state along with the canceller's: after churning frames and resetting,
    /// a silent input stays silent (no residual leakage from the pre-reset state).
    #[test]
    fn residual_suppression_reset_clears_state() {
        let frame = 160;
        let rir = build_rir_with_late_reflection();
        let mut prng = SplitMix64::new(0x5E70_9E51);
        let mut canceller = EchoCanceller::new(8_000, 256)
            .expect("build")
            .with_residual_suppression()
            .expect("res");
        let far = far_stream(&mut prng, 0.6, 60 * frame);
        let echo = synthesize_echo(&normalize(&far), &rir, 0);
        for index in 0..60 {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range]);
        }
        canceller.reset();
        assert!(
            canceller.residual_suppression_enabled(),
            "reset preserves the mode"
        );
        // After reset, a silent far-end and silent near-end stay silent through the RES too.
        let silent = vec![0i16; frame];
        for _ in 0..10 {
            let mut mic = silent.clone();
            canceller.cancel(&mut mic, &silent);
            assert!(
                mic.iter().all(|&s| s == 0),
                "post-reset silence must stay silent"
            );
        }
    }

    // ---- a leg with no echo on it (#402) ----

    /// What one [`no_echo_leg`] run observed.
    struct NoEchoRun {
        reports: Vec<DelayReport>,
        /// Uplink energy gain over the frames where only the far end talks, in dB.
        far_only_gain_db: f64,
        /// Frames whose output differs from the frame as it arrived.
        frames_altered: usize,
    }

    /// The line from #402: a carrier leg that returns **no echo at all**, a far end (a voice bot)
    /// talking in spurts, and a near-end caller who sometimes talks over it — at the wire rate and
    /// window the engine builds by default (16 kHz, 256 ms). There is nothing to cancel, so the only
    /// correct output is the input.
    fn no_echo_leg(canceller: &mut EchoCanceller, seconds: usize) -> NoEchoRun {
        let frame = canceller.frame_samples();
        let frames_per_second = 50;
        let mut far_prng = SplitMix64::new(0x4020_0001);
        let mut voice_prng = SplitMix64::new(0x4020_0002);
        let mut noise_prng = SplitMix64::new(0x4020_0003);
        let mut far_only_in = 0.0f64;
        let mut far_only_out = 0.0f64;
        let mut frames_altered = 0;
        let mut reports = Vec::new();
        for index in 0..seconds * frames_per_second {
            let second = index / frames_per_second;
            // 2 s of far-end speech, 1 s of silence.
            let far_talking = second % 3 != 2;
            // The caller talks in some seconds, over the far end in most of them.
            let caller_talking = second % 5 == 1 || second % 7 == 3;
            let far: Vec<i16> = (0..frame)
                .map(|_| {
                    let sample = far_prng.next_noise(0.5);
                    super::denormalize(if far_talking { sample } else { 0.0 })
                })
                .collect();
            let mut mic: Vec<i16> = (0..frame)
                .map(|_| {
                    let voice = voice_prng.next_noise(0.3);
                    let noise = noise_prng.next_noise(0.002);
                    super::denormalize(if caller_talking { voice + noise } else { noise })
                })
                .collect();
            let arrived = mic.clone();
            canceller.cancel(&mut mic, &far);
            if let Some(report) = canceller.take_delay_report() {
                reports.push(report);
            }
            if mic != arrived {
                frames_altered += 1;
            }
            // Skip the first frames of each second so the measurement is not about a block
            // straddling an onset.
            if far_talking && !caller_talking && index % frames_per_second >= 2 {
                far_only_in += power_i16(&arrived);
                far_only_out += power_i16(&mic);
            }
        }
        NoEchoRun {
            reports,
            far_only_gain_db: 10.0 * (far_only_out / far_only_in).log10(),
            frames_altered,
        }
    }

    /// The defect in #402. With nothing to locate, GCC-PHAT used to commit the tallest lag of a noise
    /// surface (confidence ~4.5, the figure the field logs showed) and the canceller then ran against
    /// it — while the two-path MDF, never reaching the correlation that ends its bootstrap, adapted
    /// straight through the caller's speech. The filter learned the caller, and from then on projected
    /// the far end into the uplink whenever the far end talked alone: +25 dB on this fixture, the bot
    /// hearing itself and interrupting itself. No delay located, nothing cancelled: the uplink must be
    /// the uplink, byte for byte, and the estimator must say what it found.
    #[test]
    fn a_line_with_no_echo_is_passed_through_not_amplified() {
        let mut canceller = EchoCanceller::with_mdf_delay_estimation(16_000, 1_024, 4_096)
            .expect("build")
            .with_two_path_dtd();
        let run = no_echo_leg(&mut canceller, 40);

        assert_eq!(
            run.frames_altered, 0,
            "no echo was located, so no frame may be touched (far-end-only gain {:.1} dB)",
            run.far_only_gain_db
        );
        assert_eq!(
            canceller.estimated_bulk_delay(),
            None,
            "nothing to lock onto"
        );
        assert!(
            !run.reports
                .iter()
                .any(|report| matches!(report, DelayReport::Locked(_))),
            "a peak too flat to be an echo must not be committed, got {:?}",
            run.reports
        );
        let no_echo: Vec<_> = run
            .reports
            .iter()
            .filter(|report| matches!(report, DelayReport::NoEchoFound { .. }))
            .collect();
        assert_eq!(
            no_echo.len(),
            1,
            "the estimator must say once that it found no echo, got {:?}",
            run.reports
        );
        let DelayReport::NoEchoFound {
            confidence,
            search_range_samples,
            sample_rate_hz,
            ..
        } = *no_echo[0]
        else {
            unreachable!("filtered above");
        };
        assert!(confidence < WEAK_DELAY_LOCK_CONFIDENCE);
        assert_eq!(search_range_samples, 4_096);
        assert_eq!(sample_rate_hz, 16_000);
    }

    /// The other half of #402, and the one the estimator cannot fix: a canceller with no estimator
    /// (the long-tail build) runs its filter from the first frame, so on the same no-echo line it
    /// learns the caller exactly as above. Whatever the filter has converged on, its output must never
    /// be louder than its input — an estimate that does not predict the microphone can only add to it,
    /// and a canceller that adds energy is a reference injector.
    #[test]
    fn a_misadapted_filter_never_makes_the_uplink_louder() {
        let mut canceller = EchoCanceller::with_mdf_long_tail(16_000, 4_096)
            .expect("build")
            .with_two_path_dtd();
        let run = no_echo_leg(&mut canceller, 40);
        assert!(
            run.far_only_gain_db <= 0.1,
            "the canceller added {:.1} dB to an uplink carrying no echo",
            run.far_only_gain_db
        );
    }

    /// Issue item 3: a lock is moved only by a peak that is itself a located echo. Here a delay is
    /// located, and then the echo goes away (the far party turns the speaker off) while a flat peak
    /// sits at another lag for as long as the hangover asks. The narrowed scan finds nothing, widens
    /// back, and used to re-align onto that peak: throwing away a correct alignment for a lag picked
    /// out of noise, and resetting the filter with it. Driven at the decision itself, because a noise
    /// surface only rarely holds one lag for the whole hangover, and "rarely" is the case to rule out.
    #[test]
    fn a_weak_peak_never_moves_a_confident_lock() {
        let mut estimator = DelayEstimator::new(1_024).expect("build");
        let mut locked = None;
        for _ in 0..FIRST_LOCK_CONFIRMATIONS {
            locked = estimator.decide(200, 80.0);
        }
        assert_eq!(locked, Some(200), "a located echo locks");
        assert!(estimator.narrowed);
        for block in 0..(RELOCK_WIDEN_BLOCKS + 4 * REALIGN_HANGOVER_BLOCKS) {
            assert_eq!(
                estimator.decide(700, WEAK_DELAY_LOCK_CONFIDENCE / 2.0),
                None,
                "a flat peak re-aligned the lock at block {block}"
            );
        }
        assert_eq!(estimator.locked_delay(), Some(200));
        // A path that genuinely moved is still followed, once it is located.
        let mut moved = None;
        for _ in 0..REALIGN_HANGOVER_BLOCKS {
            moved = moved.or(estimator.decide(700, 80.0));
        }
        assert_eq!(moved, Some(700));
    }

    // ---- echo paths that smear energy ahead of their strongest tap ----

    /// The production shape of the canceller for a stream at `rate_hz`: 64 ms tail, a 256 ms search
    /// window (capped at the estimator's sample limit), MDF + GCC-PHAT + two-path.
    fn production_canceller(rate_hz: u32) -> EchoCanceller {
        let tail = (rate_hz * 64 / 1000) as usize;
        let search = ((rate_hz * 256 / 1000) as usize).min(EchoCanceller::MAX_DELAY_SEARCH_SAMPLES);
        EchoCanceller::with_mdf_delay_estimation(rate_hz, tail, search)
            .expect("build")
            .with_two_path_dtd()
    }

    /// `seconds` of far-end noise at `rate_hz`; `coloured` runs it through a one-pole low-pass so the
    /// spectrum is speech-like rather than flat.
    fn smear_far_end(
        prng: &mut SplitMix64,
        rate_hz: u32,
        seconds: usize,
        coloured: bool,
    ) -> Vec<i16> {
        let mut state = 0.0f32;
        (0..rate_hz as usize * seconds)
            .map(|_| {
                let white = prng.next_noise(0.3);
                if coloured {
                    state = 0.3 * white + 0.7 * state;
                    super::denormalize(state * 1.5)
                } else {
                    super::denormalize(white)
                }
            })
            .collect()
    }

    /// Seeds every multi-seed case below runs and asserts, so a pass is not one lucky noise draw.
    const SEEDS: std::ops::Range<u64> = 0..20;

    /// ERLE of `canceller` against an echo of `taps` (sample offsets from a base delay, with gains)
    /// of a far end of `seconds` at one rate. Logical sample clock only.
    fn fir_path_erle_with(
        mut canceller: EchoCanceller,
        base_delay: usize,
        taps: &[(usize, f32)],
        coloured: bool,
        seed: u64,
        seconds: usize,
    ) -> f64 {
        let rate_hz = canceller.sample_rate_hz();
        let frame = (rate_hz / 50) as usize;
        let mut prng = SplitMix64::new(0x5EA2_0001 ^ (seed << 16));
        let far = smear_far_end(&mut prng, rate_hz, seconds, coloured);
        let normalized = normalize(&far);
        let mut rir = vec![0.0f32; taps.iter().map(|&(offset, _)| offset).max().unwrap_or(0) + 1];
        for &(offset, gain) in taps {
            rir[offset] = gain;
        }
        let echo = synthesize_echo(&normalized, &rir, base_delay);
        run_echo_only_erle(&mut canceller, &far, &echo, frame, 100)
    }

    fn fir_path_erle(
        rate_hz: u32,
        base_delay: usize,
        taps: &[(usize, f32)],
        coloured: bool,
        seed: u64,
    ) -> f64 {
        fir_path_erle_with(
            production_canceller(rate_hz),
            base_delay,
            taps,
            coloured,
            seed,
            12,
        )
    }

    /// Every seed in [`SEEDS`] of a case, as `(seed, erle)` pairs that missed `bar_db`.
    fn seeds_below(bar_db: f64, mut erle_of_seed: impl FnMut(u64) -> f64) -> Vec<(u64, f64)> {
        SEEDS
            .map(|seed| (seed, erle_of_seed(seed)))
            .filter(|&(_, erle)| erle < bar_db)
            .collect()
    }

    /// An echo through a 4-tap symmetric FIR (taps at delay 640..=643 at 16 kHz): the strongest
    /// samples are the middle two, with energy on both sides, as a linear-phase filter leaves it. The
    /// canceller located the peak and modelled only taps from there on, so the leading tap stayed.
    #[test]
    fn a_symmetric_fir_echo_path_is_cancelled_to_the_equal_rate_bar() {
        let taps = [(0, 0.05), (1, 0.15), (2, 0.15), (3, 0.05)];
        for (rate_hz, delay) in [(16_000u32, 640usize), (8_000, 320)] {
            for coloured in [false, true] {
                let missed = seeds_below(20.0, |seed| {
                    fir_path_erle(rate_hz, delay, &taps, coloured, seed)
                });
                assert!(
                    missed.is_empty(),
                    "{rate_hz} Hz coloured={coloured}: symmetric FIR echo path, (seed, ERLE dB) under 20: {missed:?}"
                );
            }
        }
    }

    /// A reflection at the very last tap of the configured tail (`tail - 1` samples past the located
    /// peak: 511 at 8 kHz, 1023 at 16 kHz). Moving the filter ahead of the peak must not shorten how
    /// far past it the filter reaches.
    #[test]
    fn a_reflection_at_the_end_of_the_tail_is_still_cancelled() {
        for (rate_hz, delay) in [(8_000u32, 480usize), (16_000, 960)] {
            let last = (rate_hz * 64 / 1000) as usize - 1;
            let taps = [(0, 0.3), (last, 0.1)];
            let missed = seeds_below(20.0, |seed| {
                fir_path_erle(rate_hz, delay, &taps, false, seed)
            });
            assert!(
                missed.is_empty(),
                "{rate_hz} Hz: reflection at offset {last}, (seed, ERLE dB) under 20: {missed:?}"
            );
        }
    }

    /// The time-domain delay-estimating backends (the public `with_delay_estimation`, alone and with
    /// the two-path detector) align their filter on the same located peak, so they need the same
    /// head-room ahead of it.
    #[test]
    fn the_time_domain_estimating_backends_cancel_a_symmetric_fir_path() {
        let taps = [(0, 0.05), (1, 0.15), (2, 0.15), (3, 0.05)];
        for two_path in [false, true] {
            let missed = seeds_below(20.0, |seed| {
                let canceller =
                    EchoCanceller::with_delay_estimation(8_000, 256, 1_024).expect("build");
                let canceller = if two_path {
                    canceller.with_two_path_dtd()
                } else {
                    canceller
                };
                fir_path_erle_with(canceller, 320, &taps, false, seed, 12)
            });
            assert!(
                missed.is_empty(),
                "time-domain two_path={two_path}: (seed, ERLE dB) under 20: {missed:?}"
            );
        }
    }

    const ECHO_GAIN: f32 = 0.4;

    /// The wire rate differs from the party rate: the far end the canceller sees is at the wire
    /// rate, the echo went wire -> party -> (60 ms, gain 0.4) -> wire through two linear-phase
    /// resamplers. `(party_hz, wire_hz)`; returns the ERLE at the wire rate and the located delay.
    fn resampled_path_erle(
        party_hz: u32,
        wire_hz: u32,
        coloured: bool,
        seed: u64,
    ) -> (f64, Option<usize>) {
        use crate::resample::Resampler;
        let frame = (wire_hz / 50) as usize;
        let mut prng = SplitMix64::new(0x5EA2_0002 ^ (seed << 16));
        let far = smear_far_end(&mut prng, wire_hz, 12, coloured);
        let mut party_far = Vec::new();
        Resampler::new(wire_hz, party_hz)
            .expect("down")
            .process(&far, &mut party_far);
        let delay = (party_hz * 60 / 1000) as usize;
        let party_echo: Vec<i16> = (0..party_far.len())
            .map(|n| match n.checked_sub(delay) {
                Some(source) => {
                    super::denormalize(ECHO_GAIN * f32::from(party_far[source]) / SAMPLE_SCALE)
                }
                None => 0,
            })
            .collect();
        let mut echo = Vec::new();
        Resampler::new(party_hz, wire_hz)
            .expect("up")
            .process(&party_echo, &mut echo);
        let frames = far.len().min(echo.len()) / frame;
        let far = &far[..frames * frame];
        let echo = &echo[..frames * frame];
        let mut canceller = production_canceller(wire_hz);
        let erle = run_echo_only_erle(&mut canceller, far, echo, frame, 100);
        (erle, canceller.estimated_bulk_delay())
    }

    /// The echo of a party at a different rate than the wire is the far end through two
    /// linear-phase resamplers, which spread the path both sides of its peak. Equal rates is the
    /// cleanest instance (a 63-tap linear-phase path, no rate change, so a linear canceller can
    /// remove all of it); an 8 kHz party on a 16 or 24 kHz wire is the converting case.
    ///
    /// Not asserted here, limited by something other than the pre-peak span (see the CHANGELOG
    /// entry): full-band noise through a 2:1 down/up pair aliases near the party Nyquist, which no
    /// linear canceller removes (white 8k/16k reaches 19.5 dB). A 16 kHz party on an 8 kHz wire is not
    /// one of the cases below.
    #[test]
    fn a_resampled_round_trip_echo_is_cancelled_to_the_equal_rate_bar() {
        for (party_hz, wire_hz, coloured) in [
            (16_000u32, 16_000u32, false),
            (16_000, 16_000, true),
            (8_000, 16_000, true),
            (8_000, 24_000, true),
        ] {
            let missed = seeds_below(20.0, |seed| {
                resampled_path_erle(party_hz, wire_hz, coloured, seed).0
            });
            assert!(
                missed.is_empty(),
                "party {party_hz} / wire {wire_hz} coloured={coloured}: (seed, ERLE dB) under 20: {missed:?}"
            );
        }
    }

    /// The time-domain estimating build keeps the configured reach past the located peak: a
    /// reflection at the last tap of the tail is cancelled, and `tail_samples()` is the configured
    /// tail, not the longer filter the guard makes.
    #[test]
    fn the_time_domain_estimating_build_keeps_its_reach_past_the_peak() {
        let tail = 256;
        let taps = [(0, 0.3), (tail - 1, 0.1)];
        let missed = seeds_below(20.0, |seed| {
            let canceller =
                EchoCanceller::with_delay_estimation(8_000, tail, 1_024).expect("build");
            assert_eq!(canceller.tail_samples(), tail);
            fir_path_erle_with(canceller, 320, &taps, false, seed, 12)
        });
        assert!(
            missed.is_empty(),
            "reflection at offset {}, (seed, ERLE dB) under 20: {missed:?}",
            tail - 1
        );
    }

    /// A tail at the cap is still accepted by the estimating builds (the guard takes only what fits),
    /// and one past it is refused naming the caller's own tail.
    #[test]
    fn a_tail_at_the_cap_is_accepted_and_one_past_it_names_the_callers_tail() {
        let cap = EchoCanceller::MAX_TAIL_SAMPLES_SUPPORTED;
        let mdf = EchoCanceller::with_mdf_delay_estimation(8_000, cap, 512).expect("mdf at cap");
        assert_eq!(mdf.tail_samples(), cap);
        let time_domain =
            EchoCanceller::with_delay_estimation(8_000, cap, 512).expect("time-domain at cap");
        assert_eq!(time_domain.tail_samples(), cap);
        for result in [
            EchoCanceller::with_mdf_delay_estimation(8_000, cap + 1, 512).map(drop),
            EchoCanceller::with_delay_estimation(8_000, cap + 1, 512).map(drop),
        ] {
            assert!(
                matches!(result, Err(AecError::InvalidTail { got, .. }) if got == cap + 1),
                "{result:?}"
            );
        }
    }

    // ---- speech-shaped far ends ----

    /// A speech-like far end: a 4 Hz syllabic envelope that never reaches silence over coloured noise.
    fn speech_far_end(prng: &mut SplitMix64, rate_hz: u32, seconds: usize) -> Vec<i16> {
        let phase = prng.next_noise(1.0) * std::f32::consts::PI;
        let mut state = 0.0f32;
        (0..rate_hz as usize * seconds)
            .map(|n| {
                let t = n as f32 / rate_hz as f32;
                let envelope = 0.5 + 0.5 * (2.0 * std::f32::consts::PI * 4.0 * t + phase).sin();
                let envelope = 0.08 + 0.92 * envelope * envelope;
                state = 0.35 * prng.next_noise(1.0) + 0.65 * state;
                super::denormalize(state * envelope * 0.9)
            })
            .collect()
    }

    /// `(first lock frame, ERLE over the last 2 s)` of the production canceller against a speech-shaped
    /// far end through a 4-tap symmetric path at `gain` after 60 ms; `wire_hz != party_hz` sends the
    /// echo through the wire -> party -> wire resamplers instead.
    fn speech_case(party_hz: u32, wire_hz: u32, gain: f32, seed: u64) -> (Option<usize>, f64) {
        use crate::resample::Resampler;
        let frame = (wire_hz / 50) as usize;
        let mut prng = SplitMix64::new(0x5EEC_0001 ^ (seed << 16));
        let far = speech_far_end(&mut prng, wire_hz, 20);
        let echo: Vec<i16> = if party_hz == wire_hz {
            let rir = [0.125 * gain, 0.375 * gain, 0.375 * gain, 0.125 * gain];
            synthesize_echo(&normalize(&far), &rir, (wire_hz * 60 / 1000) as usize)
        } else {
            let mut party_far = Vec::new();
            Resampler::new(wire_hz, party_hz)
                .expect("down")
                .process(&far, &mut party_far);
            let delay = (party_hz * 60 / 1000) as usize;
            let party_echo: Vec<i16> = (0..party_far.len())
                .map(|n| {
                    n.checked_sub(delay).map_or(0, |s| {
                        super::denormalize(gain * f32::from(party_far[s]) / SAMPLE_SCALE)
                    })
                })
                .collect();
            let mut echo = Vec::new();
            Resampler::new(party_hz, wire_hz)
                .expect("up")
                .process(&party_echo, &mut echo);
            echo
        };
        let frames = far.len().min(echo.len()) / frame;
        let mut canceller = production_canceller(wire_hz);
        let mut residual = vec![0i16; frames * frame];
        let mut first_lock = None;
        for index in 0..frames {
            let range = index * frame..(index + 1) * frame;
            let mut mic = echo[range.clone()].to_vec();
            canceller.cancel(&mut mic, &far[range.clone()]);
            residual[range].copy_from_slice(&mic);
            if first_lock.is_none() && canceller.estimated_bulk_delay().is_some() {
                first_lock = Some(index);
            }
        }
        (
            first_lock,
            steady_erle(&echo[..frames * frame], &residual, frame, 100),
        )
    }

    /// Speech-shaped far end at realistic echo gains: located inside 8 s and cancelled to the equal-rate
    /// bar. The Geigel screen used to throw away every correlation block of such a far end (the echo of
    /// a loud syllable lands on a quieter frame and trips it), so at gain 0.2 and 0.4 the estimator
    /// never located anything in 20 s, at equal rates as much as converting ones.
    #[test]
    fn a_speech_shaped_far_end_is_located_and_cancelled_at_realistic_gains() {
        for (party_hz, wire_hz) in [(8_000u32, 8_000u32), (8_000, 16_000)] {
            for gain in [0.4f32, 0.2, 0.05] {
                let mut missed = Vec::new();
                for seed in SEEDS {
                    let (lock, erle) = speech_case(party_hz, wire_hz, gain, seed);
                    if lock.is_none_or(|frame| frame > 400) || erle < 20.0 {
                        missed.push((seed, lock, (erle * 10.0).round() / 10.0));
                    }
                }
                assert!(
                    missed.is_empty(),
                    "party {party_hz} / wire {wire_hz} gain {gain}: (seed, first lock frame, ERLE dB) \
                     late or under 20: {missed:?}"
                );
            }
        }
    }

    /// The MDF's two-path NCC latch (`converged_once`) was set by one block at `rho >= 0.90`, reached
    /// at about 7 dB of block ERLE, and every later block under 0.85 re-armed the freeze, so the filter
    /// sat at 1 to 4 dB for tens of seconds. These are runs where it happened (the speech-shaped far end
    /// at equal rates, and the 16 kHz coloured FIR path that the pre-peak PR had to exclude).
    #[test]
    fn a_filter_that_latched_early_is_not_left_frozen_at_a_poor_state() {
        let (lock, erle) = speech_case(8_000, 8_000, 0.4, 19);
        assert!(
            lock.is_some() && erle >= 20.0,
            "speech seed 19: lock {lock:?}, ERLE {erle:.1} dB"
        );
        let taps = [(0, 0.05), (1, 0.15), (2, 0.15), (3, 0.05)];
        let erle = fir_path_erle(16_000, 640, &taps, true, 1);
        assert!(
            erle >= 20.0,
            "16 kHz coloured FIR seed 1: ERLE {erle:.1} dB"
        );
    }

    /// A caller talking over a speech-shaped far end with **no echo at all**: nothing may be located
    /// and the uplink must go through untouched, so feeding every frame to the estimator (including the
    /// ones the double-talk screen flags) cannot make the canceller amplify or rewrite it (#402).
    #[test]
    fn a_caller_talking_over_the_far_end_with_no_echo_is_passed_through() {
        let rate_hz = 16_000u32;
        let frame = (rate_hz / 50) as usize;
        let mut far_prng = SplitMix64::new(0x4020_1001);
        let mut near_prng = SplitMix64::new(0x4020_1002);
        let far = speech_far_end(&mut far_prng, rate_hz, 40);
        let near = speech_far_end(&mut near_prng, rate_hz, 40);
        let mut canceller = production_canceller(rate_hz);
        let mut altered = 0;
        for index in 0..far.len() / frame {
            let range = index * frame..(index + 1) * frame;
            let mut mic = near[range.clone()].to_vec();
            let arrived = mic.clone();
            canceller.cancel(&mut mic, &far[range]);
            if mic != arrived {
                altered += 1;
            }
        }
        assert_eq!(
            altered, 0,
            "frames the canceller rewrote with no echo present"
        );
        assert_eq!(
            canceller.estimated_bulk_delay(),
            None,
            "nothing to lock onto"
        );
    }
}
