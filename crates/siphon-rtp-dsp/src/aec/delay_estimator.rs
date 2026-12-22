//! The GCC-PHAT bulk-delay estimator behind [`super::EchoCanceller`]'s delay estimation: the block
//! correlation, the smoothing and peak pick, the lock/re-align decision and the report it hands out.
//! See [`DelayEstimator`].

use std::sync::atomic::Ordering;

use super::{
    AecError, DelayLock, DelayReport, DELAY_LOCKS_TOTAL, DELAY_REWIDENS_TOTAL, SAMPLE_SCALE,
    UNLOCKED_ESTIMATORS_TOTAL, WEAK_DELAY_LOCKS_TOTAL, WEAK_DELAY_LOCK_CONFIDENCE,
};
use crate::fft::{Complex, RealFft};

/// Largest bulk delay (and therefore search range) automatic estimation supports, in samples —
/// **1 s @ 8 kHz / 0.5 s @ 16 kHz**, and it bounds the estimation FFT to [`DELAY_BLOCK_MAX`].
///
/// This is a *sample* count, so it is only a duration once a rate is fixed, and it halves as the
/// rate doubles. That mattered: at 4096 (the previous value) a 16 kHz canceller — the rate every
/// speech model wants, and the one a voice-AI bridge is told to negotiate — could reach only 256 ms,
/// half of what an 8 kHz one got, on exactly the deployment most likely to need more. 8192 gives
/// 16 kHz the 512 ms that 8 kHz already had.
///
/// It is a *cap*, not a target: the FFT is sized at [`choose_block_size`] ≥ 2× the range, so asking
/// for the maximum at 16 kHz buys a 16384-point transform (~0.76 MB of estimator state per leg, the Hann taper being 64 KiB of it) and
/// pushes the first lock out to `FIRST_LOCK_CONFIRMATIONS` × 1024 ms of far-end-active audio. That
/// cost is why the engine's default sits well below this and the range is configurable per leg
/// rather than simply being pinned here — see `AEC_DELAY_SEARCH_MILLIS` in the engine.
///
/// Distinct from [`MAX_TAIL_SAMPLES`], which the two shared until the tail had to reach further.
/// This one bounds an estimation FFT; that one bounds a filter.
pub(super) const MAX_SEARCH_RANGE_SAMPLES: usize = 8_192;
/// Smallest GCC-PHAT block (a power of two). The block must be several times the search range so the
/// circular cross-correlation approximates the linear one over the whole search span.
pub(super) const DELAY_BLOCK_MIN: usize = 512;
/// Largest GCC-PHAT block (a power of two) — the FFT size at the maximum search range, i.e.
/// 2 × [`MAX_SEARCH_RANGE_SAMPLES`]. The two move together: a block that is not at least twice the
/// range leaves the longest lags dominated by circular wrap-around instead of the linear
/// correlation, so raising the range without raising this would silently degrade the estimate at
/// exactly the delays the wider range was bought for.
pub(super) const DELAY_BLOCK_MAX: usize = 16_384;
/// The two above move together or the estimate silently degrades at the longest lags — enforced at
/// compile time rather than in a test, because the failure it guards against is a *quiet* one and
/// would otherwise depend on someone running the right test after changing the right constant.
const _: () = assert!(DELAY_BLOCK_MAX >= 2 * MAX_SEARCH_RANGE_SAMPLES);
/// Phase-transform regularization: each cross-power bin is divided by `magnitude + ε`, so a
/// near-silent bin contributes ~0 phase instead of blowing up (RFC-free classical GCC-PHAT).
pub(super) const PHAT_EPSILON: f32 = 1.0e-6;
/// Leaky-integrator weight for the smoothed cross-correlation surface (`acc = λ·acc + gcc`), giving
/// an effective memory of ~1/(1−λ) ≈ 3 blocks. Smoothing averages out the finite-block noise floor so
/// the peak pick is stable, while still tracking a genuinely changed delay within a few blocks.
pub(super) const GCC_SMOOTHING: f32 = 0.7;
/// Consecutive confident decisions, all at the same lag (within [`REALIGN_TOLERANCE_SAMPLES`]), that
/// the **first** lock needs, so it never rests on one block of evidence: the surface is smoothed, but
/// one transient can still carry it. A re-align after a lock keeps its own, longer hangover.
pub(super) const FIRST_LOCK_CONFIRMATIONS: usize = 3;
/// A new peak this many samples or less from the committed delay is treated as the *same* delay (no
/// re-align) — it absorbs the ±1-sample GCC jitter a stable path shows block to block.
pub(super) const REALIGN_TOLERANCE_SAMPLES: usize = 8;
/// A genuinely different peak must persist for this many consecutive decision blocks before the
/// alignment is moved — the hangover that stops a transient from thrashing the ring/weights.
pub(super) const REALIGN_HANGOVER_BLOCKS: usize = 5;
/// Once a delay is located confidently, the peak search narrows to `committed ± search_range/this`,
/// so lags the echo demonstrably does not occupy stop competing for the pick.
///
/// A **fraction of the search range** rather than a sample count, deliberately. The estimator works
/// purely in samples and is never told the sample rate, so any fixed sample margin would be two
/// different durations at 8 and 16 kHz — the trap that produced the defect this whole path exists to
/// fix. A fraction is rate-free, and it scales the right way besides: a leg configured with a wide
/// window is one whose path length is uncertain, and it earns a proportionally wider re-lock margin,
/// while a LAN leg on a narrow window gets a tight one. At the 256 ms default this is 32 ms at
/// either rate.
pub(super) const RELOCK_MARGIN_DIVISOR: usize = 8;
/// Floor for the narrowed margin, so a very short search range cannot collapse the scan onto a band
/// narrower than the ±1-sample jitter [`REALIGN_TOLERANCE_SAMPLES`] already absorbs.
pub(super) const RELOCK_MARGIN_FLOOR_SAMPLES: usize = REALIGN_TOLERANCE_SAMPLES * 2;
/// Consecutive blocks (past the far-end energy floor) whose narrowed peak fails [`WEAK_DELAY_LOCK_CONFIDENCE`] before the
/// scan widens back to the full range.
///
/// Longer than [`REALIGN_HANGOVER_BLOCKS`] on purpose: a path that moved *within* the margin should
/// be followed by the ordinary re-align, and only a path that left the margin entirely — a re-INVITE
/// onto a different carrier route — should cost a widen. Without this the narrowing would be a trap:
/// once locked, the estimator could never again see a delay outside its own margin.
pub(super) const RELOCK_WIDEN_BLOCKS: usize = 6;
/// Mean per-sample far-end block energy (normalized) below which a block carries no echo to correlate, so
/// it is skipped for estimation (a silent far-end produces only a noise correlation).
pub(super) const DELAY_FAR_ENERGY_FLOOR: f32 = 1.0e-6;
/// Frames the estimator may consume without committing anything before it reports itself stuck
/// ([`DelayReport::NeverLocked`]). 500 frames is ~10 s at the 20 ms media tick — long enough that a
/// leg whose far end simply has not spoken yet is not accused, short enough that a leg which never
/// gets a clean look at its echo says so inside the first turn of a conversation.
pub(super) const UNLOCKED_REPORT_FRAMES: usize = 500;

/// The GCC-PHAT block size for a search range: the smallest power of two that is at least twice the
/// range (so the circular cross-correlation approximates the linear one across the whole search
/// span), clamped to `[DELAY_BLOCK_MIN, DELAY_BLOCK_MAX]`.
pub(super) fn choose_block_size(search_range: usize) -> usize {
    (2 * search_range)
        .next_power_of_two()
        .clamp(DELAY_BLOCK_MIN, DELAY_BLOCK_MAX)
}

/// A **GCC-PHAT** bulk-delay estimator (Knapp & Carter 1976).
///
/// It buffers time-contiguous near-end and far-end samples into a preallocated power-of-two block,
/// and on each full block computes the phase-transformed cross-correlation:
///
/// ```text
///   Near = FFT(near_block),  Far = FFT(far_block)          (real FFT, N/2+1 bins)
///   G[k] = Near[k]·conj(Far[k])                            (cross-power spectrum)
///   G_phat[k] = G[k] / (|G[k]| + ε)                        (phase transform: keep only phase)
///   gcc[τ] = IFFT(G_phat)[τ] = Σ_n near[n]·far[n − τ]      (generalized cross-correlation, real)
/// ```
///
/// The peak lag `τ*` over `0 ..= search_range` is the delay by which the near-end echo lags the
/// reference (`near[n] ≈ Σ_k h[k]·far[n − τ]` puts the correlation peak at `τ = delay`). Because both
/// blocks are real, `G` and `G_phat` are Hermitian, so the correlation is real and the whole thing
/// runs on the `N/2+1`-bin half-spectrum through [`RealFft`].
///
/// The phase transform whitens both spectra, so `G_phat = H/|H|` (the echo path's phase-only impulse
/// response) — its peak sits at the path's dominant tap, i.e. the bulk delay, independent of the
/// reference spectrum's colour. That is what makes GCC-PHAT sharp and speech-robust.
///
/// ## Smoothing & hangover (no thrash)
/// The correlation surface is accumulated with a leaky integrator ([`GCC_SMOOTHING`]) across blocks,
/// so the peak pick rests on several blocks of evidence rather than one noisy block. A committed
/// delay only moves when a *different* peak (more than [`REALIGN_TOLERANCE_SAMPLES`] away) persists
/// for [`REALIGN_HANGOVER_BLOCKS`] consecutive decisions; a stable path therefore locks once and
/// holds. Silent far-end blocks (no echo) are skipped; every other block feeds the surface, whatever the
/// near end is doing (see [`DelayEstimator::observe`]).
///
/// ## Allocation
/// Every buffer (block assembly, spectra, cross-power, correlation, accumulator) is sized once in
/// [`DelayEstimator::new`]; [`DelayEstimator::observe`] is allocation-free.
#[derive(Clone, Debug)]
pub(super) struct DelayEstimator {
    /// GCC-PHAT block length `N` (a power of two).
    pub(super) block_size: usize,
    /// Largest lag searched (`τ ∈ 0..=search_range`).
    pub(super) search_range: usize,
    /// The real FFT/IFFT for `block_size`.
    pub(super) fft: RealFft,
    /// Assembled near-end block (normalized `f32`), `block_size` samples.
    pub(super) near_block: Vec<f32>,
    /// Assembled far-end block (normalized `f32`), `block_size` samples.
    pub(super) far_block: Vec<f32>,
    /// `Near` spectrum, `N/2+1` bins.
    pub(super) near_spectrum: Vec<Complex>,
    /// `Far` spectrum, `N/2+1` bins.
    pub(super) far_spectrum: Vec<Complex>,
    /// Phase-transformed cross-power `G_phat`, `N/2+1` bins.
    pub(super) cross: Vec<Complex>,
    /// Generalized cross-correlation `gcc`, `block_size` real samples.
    pub(super) gcc: Vec<f32>,
    /// Leaky-integrated correlation surface over `0..=search_range`.
    pub(super) accumulator: Vec<f32>,
    /// Samples currently buffered in the block-assembly buffers.
    pub(super) fill: usize,
    /// Analysis taper applied to both blocks before the transform, see [`DelayEstimator::taper`].
    pub(super) taper: Vec<f32>,
    /// The lag a first lock is being confirmed on (valid while `first_confirmations > 0`).
    pub(super) first_candidate: usize,
    /// Consecutive confident blocks that peaked at [`Self::first_candidate`], see
    /// [`FIRST_LOCK_CONFIRMATIONS`].
    pub(super) first_confirmations: usize,
    /// Whether a delay has been locked at least once.
    pub(super) locked: bool,
    /// The currently committed delay estimate (valid once `locked`).
    pub(super) committed_delay: usize,
    /// A pending different-delay candidate awaiting hangover confirmation.
    pub(super) candidate_delay: usize,
    /// Consecutive decisions the candidate has held.
    pub(super) candidate_count: usize,
    /// The latest commit awaiting collection by [`EchoCanceller::take_delay_report`]. Written only
    /// when a delay is actually committed (a first lock or a hangover-confirmed re-align), so the
    /// per-frame path never touches it once a stable path has locked.
    pub(super) pending_lock: Option<PendingLock>,
    /// Frames fed to [`DelayEstimator::observe`] while still unlocked. Stops counting at the first
    /// lock, so it is the age of the estimator's *failure*, not of the call.
    pub(super) frames_unlocked: usize,
    /// Blocks assembled but discarded before accumulation while still unlocked because the far end
    /// was silent (nothing to correlate). It is what separates "there is no echo to find" from "the
    /// far end never gave the estimator anything to look at".
    pub(super) blocks_dropped: usize,
    /// Whether the one-shot never-locked report has already been raised, so a leg that genuinely has
    /// no far-end audio reports once rather than every frame for the life of the call.
    pub(super) unlocked_reported: bool,
    /// The most recent peak rejected while unlocked, as `(lag, confidence)`: too flat to be an echo,
    /// or confident but not confirmed at one lag over [`FIRST_LOCK_CONFIRMATIONS`] blocks.
    /// `Some` means the estimator *has* judged the surface and found nothing, which is what turns the
    /// one-shot unlocked report into [`DelayReport::NoEchoFound`] rather than
    /// [`DelayReport::NeverLocked`].
    pub(super) rejected_peak: Option<(usize, f32)>,
    /// Whether the peak search is currently restricted to the re-lock margin around
    /// [`Self::committed_delay`] — set by every commit, and every commit is a located echo.
    pub(super) narrowed: bool,
    /// Consecutive blocks (past the far-end energy floor) whose narrowed peak failed [`WEAK_DELAY_LOCK_CONFIDENCE`]. At
    /// [`RELOCK_WIDEN_BLOCKS`] the scan widens back — the escape hatch that keeps the narrowing from
    /// blinding the estimator to a path that genuinely moved.
    pub(super) low_confidence_blocks: usize,
}

/// A commit latched by [`DelayEstimator::decide`] for the canceller to hand out. Rate-free — the
/// estimator works purely in samples; [`EchoCanceller::take_delay_report`] stamps the rate on.
#[derive(Clone, Copy, Debug)]
pub(super) struct PendingLock {
    pub(super) delay_samples: usize,
    pub(super) confidence: f32,
    pub(super) first_lock: bool,
}

impl DelayEstimator {
    pub(super) fn new(search_range: usize) -> Result<Self, AecError> {
        if search_range == 0 || search_range > MAX_SEARCH_RANGE_SAMPLES {
            return Err(AecError::InvalidSearchRange {
                got: search_range,
                max: MAX_SEARCH_RANGE_SAMPLES,
            });
        }
        let block_size = choose_block_size(search_range);
        // `block_size` is a power of two in `[DELAY_BLOCK_MIN, DELAY_BLOCK_MAX]` by construction, so
        // this cannot fail; map any future contract change to the search-range error rather than
        // panicking.
        let fft = RealFft::new(block_size).map_err(|_| AecError::InvalidSearchRange {
            got: search_range,
            max: MAX_SEARCH_RANGE_SAMPLES,
        })?;
        let bins = fft.bins();
        Ok(Self {
            block_size,
            search_range,
            fft,
            near_block: vec![0.0; block_size],
            far_block: vec![0.0; block_size],
            near_spectrum: vec![Complex::default(); bins],
            far_spectrum: vec![Complex::default(); bins],
            cross: vec![Complex::default(); bins],
            gcc: vec![0.0; block_size],
            accumulator: vec![0.0; search_range + 1],
            fill: 0,
            taper: Self::taper(block_size),
            first_candidate: 0,
            first_confirmations: 0,
            locked: false,
            committed_delay: 0,
            candidate_delay: 0,
            candidate_count: 0,
            pending_lock: None,
            frames_unlocked: 0,
            blocks_dropped: 0,
            unlocked_reported: false,
            rejected_peak: None,
            narrowed: false,
            low_confidence_blocks: 0,
        })
    }

    /// The committed delay estimate once locked, else `None`.
    #[inline]
    pub(super) fn locked_delay(&self) -> Option<usize> {
        self.locked.then_some(self.committed_delay)
    }

    /// Buffer one time-contiguous frame of raw near-end and far-end samples. Every frame feeds the
    /// correlation, whatever the double-talk screens say about it: a near-end talker that is not the
    /// echo adds a flat floor to the correlation surface (which the peak's prominence already
    /// measures), and the taper and the confirmation a first lock needs keep it from making a peak.
    /// Dropping a block for one tripped frame starved the estimator of any speech-like far end: the
    /// Geigel screen trips whenever the echo of a loud syllable lands on a quieter far frame, and a
    /// block is ~25 frames (4096 samples at 8 kHz, 8192 at 16 kHz with the default window), so
    /// almost none survived. Returns `Some(delay)` when a new alignment is committed (an initial
    /// lock or a hangover-confirmed re-align), else `None`.
    pub(super) fn observe(&mut self, near: &[i16], far: &[i16]) -> Option<usize> {
        let count = near.len().min(far.len());
        // Age the *failure*, not the call: this stops the moment a delay is committed, so a leg that
        // locks normally pays one predictable-branch increment for its first second and nothing after.
        if !self.locked {
            self.frames_unlocked += 1;
        }
        let mut decision = None;
        let mut offset = 0;
        while offset < count {
            let take = (self.block_size - self.fill).min(count - offset);
            for step in 0..take {
                self.near_block[self.fill + step] = f32::from(near[offset + step]) / SAMPLE_SCALE;
                self.far_block[self.fill + step] = f32::from(far[offset + step]) / SAMPLE_SCALE;
            }
            self.fill += take;
            offset += take;
            if self.fill == self.block_size {
                if let Some(delay) = self.process_block() {
                    decision = Some(delay);
                }
                self.fill = 0;
            }
        }
        decision
    }

    /// Run GCC-PHAT over the just-assembled block, fold it into the smoothed surface, and decide
    /// whether to (re-)commit a delay.
    pub(super) fn process_block(&mut self) -> Option<usize> {
        // Skip a silent far-end block — no echo to correlate, only a noise surface.
        let far_energy: f32 =
            self.far_block.iter().map(|&s| s * s).sum::<f32>() / self.block_size as f32;
        if far_energy < DELAY_FAR_ENERGY_FLOOR {
            self.blocks_dropped += 1;
            return None;
        }

        // Taper both blocks (they are refilled from scratch, so in place), see `Self::taper`.
        for ((near, far), &weight) in self
            .near_block
            .iter_mut()
            .zip(self.far_block.iter_mut())
            .zip(self.taper.iter())
        {
            *near *= weight;
            *far *= weight;
        }
        self.fft.forward(&self.near_block, &mut self.near_spectrum);
        self.fft.forward(&self.far_block, &mut self.far_spectrum);

        // Cross-power `Near·conj(Far)`, phase-transformed to unit magnitude per bin.
        for ((slot, &near), &far) in self
            .cross
            .iter_mut()
            .zip(self.near_spectrum.iter())
            .zip(self.far_spectrum.iter())
        {
            let real = near.re * far.re + near.im * far.im;
            let imag = near.im * far.re - near.re * far.im;
            let inverse_magnitude = 1.0 / ((real * real + imag * imag).sqrt() + PHAT_EPSILON);
            *slot = Complex::new(real * inverse_magnitude, imag * inverse_magnitude);
        }

        self.fft.inverse(&self.cross, &mut self.gcc);

        for (slot, &value) in self
            .accumulator
            .iter_mut()
            .zip(self.gcc.iter().take(self.search_range + 1))
        {
            *slot = GCC_SMOOTHING * *slot + value;
        }

        let (peak, confidence) = self.peak_lag();
        self.decide(peak, confidence)
    }

    /// The analysis taper: a periodic Hann window over the block.
    ///
    /// The correlation blocks are cut out of a continuous signal, so an untapered block has a hard edge
    /// at both ends and every bin carries that edge's leakage. The phase transform gives every bin unit
    /// weight whatever it holds, and speech leaves many bins nearly empty, so what fills them decides
    /// the surface: the edge leakage, which is phase-coherent between *any* two signals. That builds a
    /// peak at a small lag out of two independent talkers (a false lock on a line with no echo at all,
    /// after which the filter subtracts the far end from the caller). Tapering the edges removes it; a
    /// real echo is unaffected because it is coherent across the whole block.
    pub(super) fn taper(block_size: usize) -> Vec<f32> {
        (0..block_size)
            .map(|index| {
                0.5 - 0.5 * (2.0 * std::f32::consts::PI * index as f32 / block_size as f32).cos()
            })
            .collect()
    }

    /// Half-width of the narrowed peak scan, in samples — see [`RELOCK_MARGIN_DIVISOR`].
    pub(super) fn relock_margin(&self) -> usize {
        (self.search_range / RELOCK_MARGIN_DIVISOR).max(RELOCK_MARGIN_FLOOR_SAMPLES)
    }

    /// Inclusive lag bounds the peak pick may choose from: the whole range while unlocked or widened,
    /// and `committed ± relock_margin` (clamped) once a confident lock has narrowed it.
    ///
    /// Only the *scan* narrows. The accumulator keeps its full `search_range + 1` length and every
    /// lag keeps being integrated, so widening back costs nothing and needs no reallocation — which
    /// is what keeps this inside the zero-per-frame-allocation gate.
    pub(super) fn scan_bounds(&self) -> (usize, usize) {
        if !self.narrowed {
            return (0, self.search_range);
        }
        let margin = self.relock_margin();
        (
            self.committed_delay.saturating_sub(margin),
            self.committed_delay
                .saturating_add(margin)
                .min(self.search_range),
        )
    }

    /// Index of the largest accumulated correlation over `0 ..= search_range`, together with that
    /// peak's **prominence** over the rest of the surface: `peak / mean|surface|`.
    ///
    /// The prominence is the only thing that distinguishes a delay the estimator *found* from one it
    /// merely *picked*: a surface with no echo in it still has a tallest sample, and `decide` must
    /// not commit it. A phase
    /// transform whitens both spectra, so a genuine path leaves `G_phat = H/|H|`, whose inverse
    /// transform is concentrated on the dominant tap and stands far above the floor; a surface with
    /// no echo in it is the maximum of `search_range + 1` noise samples, which sits at a small
    /// multiple of their mean. Scale-free by construction (a ratio of the same accumulator), so it
    /// means the same thing at any level, rate, or number of smoothed blocks.
    ///
    /// One pass, folded into the peak scan that already runs each block, so it costs an `abs` and an
    /// add per lag and never touches the per-frame path.
    pub(super) fn peak_lag(&self) -> (usize, f32) {
        // The prominence denominator stays the **whole** surface even when the pick is narrowed.
        // Confidence means "how far this peak stands above the correlation floor", and the floor is a
        // property of the surface, not of the slice being searched. Narrowing the denominator too
        // would shrink it (a band around a real peak is mostly peak), deflating confidence on exactly
        // the good locks and pushing them under `WEAK_DELAY_LOCK_CONFIDENCE` — the calibration in
        // that constant is against a full-surface mean and has to stay comparable across a narrow and
        // a wide scan, or a narrowed leg would start reporting itself broken.
        let mut absolute_total = 0.0f64;
        for &value in &self.accumulator {
            absolute_total += f64::from(value.abs());
        }
        let (low, high) = self.scan_bounds();
        let mut best_lag = low;
        let mut best_value = self.accumulator[low];
        for (offset, &value) in self.accumulator[low..=high].iter().enumerate() {
            if value > best_value {
                best_value = value;
                best_lag = low + offset;
            }
        }
        let mean_absolute = absolute_total / self.accumulator.len() as f64;
        // A flat-zero surface cannot happen here (a block only reaches this point past the far-end
        // energy floor), but division by it would yield a NaN that compares false against every
        // threshold and would therefore read as *confident*. Report no confidence instead.
        let confidence = if mean_absolute > 0.0 {
            (f64::from(best_value) / mean_absolute) as f32
        } else {
            0.0
        };
        (best_lag, confidence.max(0.0))
    }

    /// Lock/hangover decision for a freshly picked peak. `confidence` is the peak's prominence from
    /// [`DelayEstimator::peak_lag`].
    ///
    /// Only a peak that clears [`WEAK_DELAY_LOCK_CONFIDENCE`] is evidence of a delay, so only such a
    /// peak can commit a first lock or count toward a re-align. A flatter one is the tallest sample of
    /// a surface with no echo in it, and committing it is worse than committing nothing: the filter
    /// then fits whatever the near end carries against a reference that does not predict it, and
    /// projects the far end into the near end's output (#402). A flat peak therefore leaves the
    /// estimator exactly where it was: unlocked (and the leg uncancelled), or on the delay it last
    /// located.
    pub(super) fn decide(&mut self, peak: usize, confidence: f32) -> Option<usize> {
        // Scan-width bookkeeping first, so the widen decision is made on this block's evidence rather
        // than a block late. While narrowed, a run of blocks whose best in-margin lag is
        // indistinguishable from noise means the echo is no longer in the margin — the path moved —
        // and the only way to find it again is to look everywhere. A confident block resets the run,
        // so a quiet stretch never widens anything. A caller talking over the far end for
        // `RELOCK_WIDEN_BLOCKS` blocks does (the estimator takes every block, and talk-over flattens
        // the surface), which is why the rewiden counter is not a count of moved paths alone.
        if self.narrowed {
            if confidence >= WEAK_DELAY_LOCK_CONFIDENCE {
                self.low_confidence_blocks = 0;
            } else {
                self.low_confidence_blocks += 1;
                if self.low_confidence_blocks >= RELOCK_WIDEN_BLOCKS {
                    self.narrowed = false;
                    self.low_confidence_blocks = 0;
                    DELAY_REWIDENS_TOTAL.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        if confidence < WEAK_DELAY_LOCK_CONFIDENCE {
            if !self.locked {
                self.rejected_peak = Some((peak, confidence));
                self.first_confirmations = 0;
            }
            // A re-align candidate has to persist through consecutive *located* peaks; a flat block
            // in between is a gap in that evidence, not part of it.
            self.candidate_delay = self.committed_delay;
            self.candidate_count = 0;
            return None;
        }
        if !self.locked {
            // The first lock needs the same lag on `FIRST_LOCK_CONFIRMATIONS` confident blocks in a
            // row: the surface is smoothed, so one block can still be carried by a transient.
            if self.first_confirmations > 0
                && peak.abs_diff(self.first_candidate) <= REALIGN_TOLERANCE_SAMPLES
            {
                self.first_confirmations += 1;
            } else {
                self.first_candidate = peak;
                self.first_confirmations = 1;
            }
            if self.first_confirmations < FIRST_LOCK_CONFIRMATIONS {
                // Judged and not (yet) accepted: if it never is, the leg reports that no echo was
                // found rather than that the estimator was starved.
                self.rejected_peak = Some((peak, confidence));
                return None;
            }
            self.locked = true;
            self.committed_delay = peak;
            self.candidate_delay = peak;
            self.candidate_count = 0;
            self.narrow();
            self.commit_report(peak, confidence, true);
            return Some(peak);
        }
        if peak.abs_diff(self.committed_delay) <= REALIGN_TOLERANCE_SAMPLES {
            // Still the committed delay (within the stable band): clear any pending candidate.
            self.candidate_delay = self.committed_delay;
            self.candidate_count = 0;
            return None;
        }
        if peak.abs_diff(self.candidate_delay) <= REALIGN_TOLERANCE_SAMPLES {
            self.candidate_count += 1;
            if self.candidate_count >= REALIGN_HANGOVER_BLOCKS {
                self.committed_delay = self.candidate_delay;
                self.candidate_count = 0;
                // A confirmed re-align re-centres the margin on the new delay — a path that moved and
                // was found again is just as worth protecting from noise as the first lock was.
                self.narrow();
                self.commit_report(self.committed_delay, confidence, false);
                return Some(self.committed_delay);
            }
            None
        } else {
            self.candidate_delay = peak;
            self.candidate_count = 1;
            None
        }
    }

    /// Narrow the peak scan around the freshly committed delay. Only a located echo commits (see
    /// [`DelayEstimator::decide`]), so every commit is one worth protecting from noise; a surface
    /// that has produced nothing but flat peaks is never narrowed, and keeps looking everywhere.
    pub(super) fn narrow(&mut self) {
        self.low_confidence_blocks = 0;
        self.narrowed = true;
    }

    /// Latch a commit for collection and record it in the process-wide counters. Called only from
    /// [`DelayEstimator::decide`] on an actual commit, so a stable path pays this once per call.
    pub(super) fn commit_report(
        &mut self,
        delay_samples: usize,
        confidence: f32,
        first_lock: bool,
    ) {
        self.pending_lock = Some(PendingLock {
            delay_samples,
            confidence,
            first_lock,
        });
        DELAY_LOCKS_TOTAL.fetch_add(1, Ordering::Relaxed);
    }

    /// Drain the latched commit, if any, and otherwise raise the one-shot unlocked report once the
    /// estimator has been fed [`UNLOCKED_REPORT_FRAMES`] frames without committing anything:
    /// [`DelayReport::NoEchoFound`] if it judged peaks and rejected them all, else
    /// [`DelayReport::NeverLocked`].
    pub(super) fn take_report(&mut self, sample_rate_hz: u32) -> Option<DelayReport> {
        if let Some(lock) = self.pending_lock.take() {
            return Some(DelayReport::Locked(DelayLock {
                delay_samples: lock.delay_samples,
                search_range_samples: self.search_range,
                sample_rate_hz,
                confidence: lock.confidence,
                first_lock: lock.first_lock,
            }));
        }
        if self.locked || self.unlocked_reported || self.frames_unlocked < UNLOCKED_REPORT_FRAMES {
            return None;
        }
        self.unlocked_reported = true;
        if let Some((best_delay_samples, confidence)) = self.rejected_peak {
            WEAK_DELAY_LOCKS_TOTAL.fetch_add(1, Ordering::Relaxed);
            return Some(DelayReport::NoEchoFound {
                best_delay_samples,
                confidence,
                search_range_samples: self.search_range,
                sample_rate_hz,
            });
        }
        UNLOCKED_ESTIMATORS_TOTAL.fetch_add(1, Ordering::Relaxed);
        Some(DelayReport::NeverLocked {
            frames_observed: self.frames_unlocked,
            blocks_dropped: self.blocks_dropped,
            sample_rate_hz,
        })
    }

    pub(super) fn reset(&mut self) {
        self.near_block.iter_mut().for_each(|sample| *sample = 0.0);
        self.far_block.iter_mut().for_each(|sample| *sample = 0.0);
        self.accumulator.iter_mut().for_each(|slot| *slot = 0.0);
        self.fill = 0;
        self.first_confirmations = 0;
        self.first_candidate = 0;
        self.locked = false;
        self.committed_delay = 0;
        self.candidate_delay = 0;
        self.candidate_count = 0;
        self.pending_lock = None;
        self.frames_unlocked = 0;
        self.blocks_dropped = 0;
        // Deliberately re-armed: a reset re-runs the whole estimation from an unaligned ring, so if
        // *that* run never locks either it is a fresh fact about the leg and worth a fresh report.
        self.unlocked_reported = false;
        self.rejected_peak = None;
        // Back to searching everywhere. A margin is only ever justified by a lock, and this reset has
        // just discarded the lock that justified it — keeping it would search a band around a delay
        // the estimator no longer claims.
        self.narrowed = false;
        self.low_confidence_blocks = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A voiced-speech-like signal: a harmonic series at `fundamental_hz` under a 4 Hz syllabic
    /// envelope that keeps a gap between syllables. Sparse in frequency (most bins nearly empty),
    /// which is exactly what makes an un-windowed correlation block misbehave.
    fn voiced(rate_hz: f32, fundamental_hz: f32, seconds: usize, phase: f32) -> Vec<i16> {
        (0..(rate_hz as usize * seconds))
            .map(|n| {
                let t = n as f32 / rate_hz;
                let syllable =
                    (0.5 + 0.5 * (2.0 * std::f32::consts::PI * 4.0 * t + phase).sin()).powi(2);
                let mut sample = 0.0f32;
                for harmonic in 1..=20 {
                    let frequency = fundamental_hz * harmonic as f32;
                    if frequency > rate_hz / 2.0 {
                        break;
                    }
                    sample += (2.0 * std::f32::consts::PI * frequency * t).sin() / harmonic as f32;
                }
                (sample * syllable * 5_000.0) as i16
            })
            .collect()
    }

    /// Feed `near` and `far` in 20 ms frames and return the largest peak prominence any block saw.
    fn strongest_prominence(
        estimator: &mut DelayEstimator,
        near: &[i16],
        far: &[i16],
        rate_hz: f32,
    ) -> f32 {
        let frame = (rate_hz / 50.0) as usize;
        let mut strongest = 0.0f32;
        for index in 0..near.len().min(far.len()) / frame {
            let range = index * frame..(index + 1) * frame;
            estimator.observe(&near[range.clone()], &far[range]);
            if estimator.fill == 0 {
                strongest = strongest.max(estimator.peak_lag().1);
            }
        }
        strongest
    }

    /// Whether the estimator commits a lock on any block of `near` against `far` (every block is
    /// judged, not only the ones where the accumulator happens to be empty).
    fn ever_locks(estimator: &mut DelayEstimator, near: &[i16], far: &[i16], rate_hz: f32) -> bool {
        let frame = (rate_hz / 50.0) as usize;
        let mut locked = false;
        for index in 0..near.len().min(far.len()) / frame {
            let range = index * frame..(index + 1) * frame;
            locked |= estimator
                .observe(&near[range.clone()], &far[range])
                .is_some();
        }
        locked || estimator.locked_delay().is_some()
    }

    /// The correlation blocks are cut out of a continuous signal, so the taper has to bring both edges
    /// to zero and leave the middle alone, or the edge leakage fills the empty bins again.
    #[test]
    fn the_correlation_taper_is_zero_at_the_edges_and_one_in_the_middle() {
        for block in [512usize, 4_096, 16_384] {
            let taper = DelayEstimator::taper(block);
            assert_eq!(taper.len(), block);
            assert_eq!(taper[0], 0.0);
            assert!((taper[block / 2] - 1.0).abs() < 1e-6);
            assert!(
                taper[block - 1] < 1e-3,
                "the far edge must fall to zero too"
            );
            assert!(
                (taper[1] - taper[block - 1]).abs() < 1e-6,
                "symmetric about the middle"
            );
        }
    }

    /// A first lock rests on `FIRST_LOCK_CONFIRMATIONS` confident decisions in a row at one lag. One
    /// transient can carry a smoothed surface for a block (two talkers' block-edge leakage did, on a
    /// line with no echo at all, and the filter then subtracted the far end from the caller), so a
    /// flat block or a different lag starts the count again.
    #[test]
    fn a_first_lock_needs_consecutive_confident_peaks_at_one_lag() {
        let mut estimator = DelayEstimator::new(1_024).expect("build");
        for _ in 0..FIRST_LOCK_CONFIRMATIONS - 1 {
            assert_eq!(estimator.decide(200, 80.0), None, "one block is not a lock");
        }
        // A flat block in between: the run starts over.
        assert_eq!(
            estimator.decide(200, WEAK_DELAY_LOCK_CONFIDENCE / 2.0),
            None
        );
        for _ in 0..FIRST_LOCK_CONFIRMATIONS - 1 {
            assert_eq!(estimator.decide(200, 80.0), None, "the run restarted");
        }
        // A different lag: the run starts over on that one.
        for _ in 0..FIRST_LOCK_CONFIRMATIONS - 1 {
            assert_eq!(
                estimator.decide(900, 80.0),
                None,
                "a new lag restarts the run"
            );
        }
        assert_eq!(estimator.locked_delay(), None);
        // The confirming block, within the re-align tolerance of the first.
        assert_eq!(
            estimator.decide(900 + REALIGN_TOLERANCE_SAMPLES, 80.0),
            Some(900 + REALIGN_TOLERANCE_SAMPLES)
        );
        assert_eq!(
            estimator.locked_delay(),
            Some(900 + REALIGN_TOLERANCE_SAMPLES)
        );
    }

    /// A peak that clears the weak-lock bar but never repeats at one lag is judged and refused, so the
    /// leg reports that no echo was found (with the best candidate), not that the estimator was never
    /// fed a correlated block. Without recording it on the confirming path the report reads
    /// `NeverLocked`, which sends an operator looking for a starved estimator that is not there.
    #[test]
    fn a_confident_peak_that_is_never_confirmed_reports_no_echo_found() {
        let mut estimator = DelayEstimator::new(1_024).expect("build");
        for _ in 0..FIRST_LOCK_CONFIRMATIONS - 1 {
            assert_eq!(estimator.decide(200, 80.0), None);
        }
        assert_eq!(estimator.locked_delay(), None);
        estimator.frames_unlocked = UNLOCKED_REPORT_FRAMES;
        match estimator.take_report(8_000) {
            Some(DelayReport::NoEchoFound {
                best_delay_samples,
                confidence,
                ..
            }) => {
                assert_eq!(best_delay_samples, 200);
                assert!((confidence - 80.0).abs() < 1e-6);
            }
            other => panic!("expected NoEchoFound for a refused confident peak, got {other:?}"),
        }
    }

    /// Two talkers that share nothing (a line with no echo) must not read as an echo. Without the
    /// taper the block edges' leakage is phase-coherent between *any* two signals and stands up as a
    /// peak (the control: the same signals through the same estimator with a rectangular window); with
    /// it nothing locks, on any block. (A tapered block can still peak over the weak-lock bar now and
    /// then; what keeps that from being a lock is the three-in-a-row confirmation, so the assertion
    /// is on the lock, not on the surface.) Voiced signals with unrelated fundamentals, at both media
    /// rates and two window sizes.
    #[test]
    fn the_taper_keeps_two_unrelated_talkers_from_reading_as_an_echo() {
        for (rate_hz, range) in [
            (8_000.0f32, 1_024usize),
            (8_000.0, 2_048),
            (16_000.0, 4_096),
        ] {
            let far = voiced(rate_hz, 97.0, 24, 0.3);
            let near = voiced(rate_hz, 143.0, 24, 0.7);
            let mut tapered = DelayEstimator::new(range).expect("build");
            let mut rectangular = DelayEstimator::new(range).expect("build");
            rectangular
                .taper
                .iter_mut()
                .for_each(|weight| *weight = 1.0);
            let tapered_locks = ever_locks(&mut tapered, &near, &far, rate_hz);
            let rectangular_peak = strongest_prominence(&mut rectangular, &near, &far, rate_hz);
            assert!(
                !tapered_locks,
                "{rate_hz} Hz, range {range}: two unrelated talkers were located as an echo"
            );
            assert!(
                rectangular_peak >= WEAK_DELAY_LOCK_CONFIDENCE,
                "{rate_hz} Hz, range {range}: the control (rectangular window) peaked at only {rectangular_peak:.1}, \
                 so this signal no longer shows the leakage the taper exists to remove"
            );
        }
    }

    /// An echo is located after exactly three blocks of it, not on the first block
    /// that shows it: the confirmation is what stands between one block's evidence and a lock that
    /// then subtracts the far end from the caller.
    #[test]
    fn an_echo_is_located_on_the_confirming_block_and_not_before() {
        let rate_hz = 8_000usize;
        let delay = 200usize;
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let far: Vec<i16> = (0..rate_hz * 12)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                ((state >> 48) as i16) / 4
            })
            .collect();
        let near: Vec<i16> = (0..far.len())
            .map(|n| if n >= delay { far[n - delay] / 2 } else { 0 })
            .collect();
        let mut estimator = DelayEstimator::new(2_048).expect("build");
        let frame = 160;
        let mut located_at_block = None;
        let mut blocks = 0;
        for index in 0..far.len() / frame {
            let range = index * frame..(index + 1) * frame;
            let before = estimator.fill;
            estimator.observe(&near[range.clone()], &far[range]);
            if estimator.fill < before {
                blocks += 1;
            }
            if located_at_block.is_none() && estimator.locked_delay().is_some() {
                located_at_block = Some(blocks);
            }
        }
        assert_eq!(
            located_at_block,
            Some(3),
            "blocks of echo before the lock (three confirmations)"
        );
        assert!(estimator
            .locked_delay()
            .is_some_and(|located| located.abs_diff(delay) <= REALIGN_TOLERANCE_SAMPLES));
    }
}
