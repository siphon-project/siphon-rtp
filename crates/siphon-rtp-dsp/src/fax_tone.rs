//! Fax tone detection on a decoded audio stream: the calling tone (CNG) and the called terminal's
//! answer tone (CED).
//!
//! [`FaxToneDetector`] answers *is a fax machine on this leg?* from the media alone, so a controller
//! can arm the engine's fax terminal and move the call to T.38 before the fax machines start their
//! V.21 handshake.
//!
//! ## The two signals (ITU-T T.30 09/2005)
//!
//! - **CNG**, §4.2 (Figure 9): the calling terminal sends 1100 Hz, on 0.5 s, off 3 s; tolerances
//!   timing ± 15 %, frequency 1100 Hz ± 38 Hz. One burst of the right length at the right frequency
//!   is reported, at its end: its length (425 to 575 ms) is what tells it from any other 1100 Hz
//!   tone, so the report waits for the burst to finish.
//! - **CED**, §4.1.1: the called terminal sends a continuous 2100 Hz ± 15 Hz for 2.6 to 4.0 s. It is
//!   reported once it has held for [`CED_CONFIRM_MS`], well inside the shortest CED, rather than at
//!   its end: a controller that waits for the whole tone has lost three seconds of a handshake that
//!   is already running. The answer tone of a V.8 terminal (ANSam, §4.1.2: 2100 Hz with a 15 Hz
//!   amplitude modulation and, on V.25 echo-canceller-disabling variants, a phase reversal every
//!   450 ms) is the same carrier and is reported as CED too; the confirmation is shorter than the
//!   450 ms between reversals, so a reversal that breaks the run does not hide it.
//!
//! ## How
//!
//! The spectral work is [`RecordToneDetector`]'s: the same √Hann WOLA analysis front end, energy
//! gate, narrow-band concentration, second-tone rejection (which excludes DTMF) and frequency and
//! amplitude stability rules, run with parameters that describe a fax tone instead of a record tone
//! ([`fax_tone_parameters`]). One detector watches both frequencies: a CNG burst is its `Detected`
//! outcome, a CED its `Tracking` outcome once long enough. Each signal is reported once per stream.
//!
//! Everything is measured on the logical sample clock (the samples fed in), never a wall clock, and
//! [`FaxToneDetector::process`] allocates nothing.

use crate::tone_detect::{RecordToneDetector, RecordToneParameters, ToneOutcome};
use crate::DspError;

/// CNG's frequency (T.30 §4.2).
pub const CNG_FREQUENCY_HZ: f32 = 1100.0;
/// CED's frequency (T.30 §4.1.1).
pub const CED_FREQUENCY_HZ: f32 = 2100.0;

/// How far from [`CNG_FREQUENCY_HZ`] a tone is accepted as CNG: the ± 38 Hz T.30 §4.2 allows the
/// sender, plus 7 Hz for the detector's own estimate (sub-bin, a few Hz on a clean tone).
const CNG_TOLERANCE_HZ: f32 = 45.0;
/// How far from [`CED_FREQUENCY_HZ`] a tone is accepted as CED: the ± 15 Hz T.30 §4.1.1 allows the
/// sender, plus 7 Hz for the estimate, as for CNG.
const CED_TOLERANCE_HZ: f32 = 22.0;

/// The shortest CNG burst accepted, in milliseconds: 0.5 s less the 15 % T.30 §4.2 allows (425 ms),
/// less the analysis window's ± 32 ms quantisation of a burst's length, rounded down.
const CNG_MINIMUM_MS: u32 = 390;
/// The longest CNG burst accepted, in milliseconds: 0.5 s plus 15 % (575 ms) plus the same 32 ms,
/// rounded up. A longer 1100 Hz tone is not CNG.
const CNG_MAXIMUM_MS: u32 = 610;

/// How long a 2100 Hz tone must hold before it is reported as CED, in milliseconds. Far inside the
/// 2.6 s a CED lasts at the least (T.30 §4.1.1), so it never waits on the tone's end, and under the
/// 450 ms between the phase reversals of an answer tone that has them; long enough that no
/// whistle or sung note that happens to pass the stability rules is taken for one.
pub const CED_CONFIRM_MS: u32 = 400;

/// How long after a CNG burst ends it is reported, in milliseconds: the cadence guard of the
/// underlying detector, whose only job here is to see the burst's end. CNG is itself a cadence
/// (3 s between bursts), so the guard must stay well under 3 s or every burst would be rejected as
/// one; 100 ms keeps the report prompt.
const CNG_REPORT_DELAY_MS: u32 = 100;

/// Which fax tone was heard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaxTone {
    /// The calling terminal's CNG (T.30 §4.2): a fax machine is calling.
    Cng,
    /// The called terminal's CED or ANSam (T.30 §4.1): a fax machine answered.
    Ced,
}

/// A fax tone [`FaxToneDetector::process`] heard.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FaxToneDetection {
    /// Which tone.
    pub tone: FaxTone,
    /// Its measured frequency in Hz (sub-bin accurate).
    pub frequency_hz: f32,
    /// Milliseconds of audio fed to the detector before the tone started, on its sample clock.
    pub start_offset_ms: u64,
}

/// The [`RecordToneParameters`] that describe a fax tone: a window holding both frequencies, a
/// burst length that holds a CNG burst, and a cadence guard short enough for CNG's own cadence.
#[must_use]
pub fn fax_tone_parameters() -> RecordToneParameters {
    RecordToneParameters {
        // Both tones, with a bin of room either side of the accepted windows; the frequency is
        // checked against each tone's own window once the detector reports it.
        minimum_frequency_hz: CNG_FREQUENCY_HZ - CNG_TOLERANCE_HZ - 50.0,
        maximum_frequency_hz: CED_FREQUENCY_HZ + CED_TOLERANCE_HZ + 50.0,
        minimum_duration_ms: CNG_MINIMUM_MS,
        maximum_duration_ms: CNG_MAXIMUM_MS,
        cadence_guard_ms: CNG_REPORT_DELAY_MS,
        ..RecordToneParameters::default()
    }
}

/// CNG and CED detection over one decoded audio stream; see the module docs.
#[derive(Debug, Clone)]
pub struct FaxToneDetector {
    detector: RecordToneDetector,
    /// Samples fed so far: the logical clock a CED's start is placed on.
    samples: u64,
    cng_reported: bool,
    ced_reported: bool,
}

impl FaxToneDetector {
    /// Build a detector for `sample_rate_hz`.
    ///
    /// # Errors
    /// [`DspError::InvalidSampleRate`] for any rate other than 8000 or 16000 Hz.
    pub fn new(sample_rate_hz: u32) -> Result<Self, DspError> {
        Ok(Self {
            detector: RecordToneDetector::with_parameters(sample_rate_hz, fax_tone_parameters())?,
            samples: 0,
            cng_reported: false,
            ced_reported: false,
        })
    }

    /// The sample rate this detector was built for (Hz).
    #[must_use]
    pub fn sample_rate_hz(&self) -> u32 {
        self.detector.sample_rate_hz()
    }

    /// Whether both tones have been reported, after which the detector has nothing left to say.
    #[must_use]
    pub fn is_spent(&self) -> bool {
        self.cng_reported && self.ced_reported
    }

    /// Feed one frame of decoded PCM: the tone it completes, the first time each tone is heard.
    pub fn process(&mut self, frame: &[i16]) -> Option<FaxToneDetection> {
        self.samples += frame.len() as u64;
        let rate = u64::from(self.detector.sample_rate_hz());
        match self.detector.process(frame) {
            ToneOutcome::Detected(detection)
                if !self.cng_reported
                    && (detection.frequency_hz - CNG_FREQUENCY_HZ).abs() <= CNG_TOLERANCE_HZ =>
            {
                self.cng_reported = true;
                Some(FaxToneDetection {
                    tone: FaxTone::Cng,
                    frequency_hz: detection.frequency_hz,
                    start_offset_ms: detection.start_offset_ms,
                })
            }
            ToneOutcome::Tracking {
                frequency_hz,
                elapsed_ms,
            } if !self.ced_reported
                && elapsed_ms >= CED_CONFIRM_MS
                && (frequency_hz - CED_FREQUENCY_HZ).abs() <= CED_TOLERANCE_HZ =>
            {
                self.ced_reported = true;
                let now_ms = self.samples * 1000 / rate;
                Some(FaxToneDetection {
                    tone: FaxTone::Ced,
                    frequency_hz,
                    start_offset_ms: now_ms.saturating_sub(u64::from(elapsed_ms)),
                })
            }
            _ => None,
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a panic reports failure"
)]
mod tests {
    use super::*;

    /// A signal to synthesise: segments of (frequencies, milliseconds), silence when empty.
    struct Signal {
        rate: u32,
        samples: Vec<i16>,
        phase: [f64; 2],
    }

    impl Signal {
        fn new(rate: u32) -> Self {
            Self {
                rate,
                samples: Vec::new(),
                phase: [0.0; 2],
            }
        }

        /// `frequencies` summed at `amplitude` each for `ms`; `modulation` is an amplitude
        /// modulation (frequency, depth) and `reversal_ms` a phase reversal period.
        fn tone(
            &mut self,
            frequencies: &[f64],
            amplitude: f64,
            ms: u32,
            modulation: Option<(f64, f64)>,
            reversal_ms: Option<u32>,
        ) -> &mut Self {
            let count = (u64::from(self.rate) * u64::from(ms) / 1000) as usize;
            let start = self.samples.len();
            for index in 0..count {
                let time = index as f64 / f64::from(self.rate);
                let envelope = modulation.map_or(1.0, |(frequency, depth)| {
                    1.0 + depth * (2.0 * std::f64::consts::PI * frequency * time).sin()
                });
                let sign = reversal_ms.map_or(1.0, |period| {
                    if (index * 1000 / self.rate as usize / period as usize) % 2 == 0 {
                        1.0
                    } else {
                        -1.0
                    }
                });
                let mut value = 0.0;
                for (slot, &frequency) in frequencies.iter().enumerate() {
                    value += self.phase[slot].sin();
                    self.phase[slot] +=
                        2.0 * std::f64::consts::PI * frequency / f64::from(self.rate);
                }
                self.samples
                    .push((amplitude * envelope * sign * value).round() as i16);
            }
            let _ = start;
            self
        }

        fn silence(&mut self, ms: u32) -> &mut Self {
            let count = (u64::from(self.rate) * u64::from(ms) / 1000) as usize;
            self.samples.extend(std::iter::repeat_n(0, count));
            self
        }

        /// Every detection, fed in 20 ms frames.
        fn detect(&self) -> Vec<FaxToneDetection> {
            let mut detector = FaxToneDetector::new(self.rate).unwrap();
            let frame = self.rate as usize / 50;
            self.samples
                .chunks(frame)
                .filter_map(|chunk| detector.process(chunk))
                .collect()
        }
    }

    /// CNG as T.30 §4.2 draws it: 1100 Hz, on 0.5 s, off 3 s, `cycles` times.
    fn cng(rate: u32, frequency: f64, on_ms: u32, cycles: usize) -> Signal {
        let mut signal = Signal::new(rate);
        signal.silence(200);
        for _ in 0..cycles {
            signal
                .tone(&[frequency], 8000.0, on_ms, None, None)
                .silence(3000);
        }
        signal
    }

    #[test]
    fn cng_is_reported_once_at_the_end_of_its_first_burst() {
        for rate in [8_000, 16_000] {
            let detections = cng(rate, 1100.0, 500, 3).detect();
            assert_eq!(detections.len(), 1, "{rate}: {detections:?}");
            let detection = detections[0];
            assert_eq!(detection.tone, FaxTone::Cng);
            assert!(
                (detection.frequency_hz - 1100.0).abs() < 5.0,
                "{detection:?}"
            );
            assert!(
                (150..=250).contains(&detection.start_offset_ms),
                "{detection:?}"
            );
        }
    }

    #[test]
    fn cng_at_the_edges_of_its_tolerances_is_reported() {
        // T.30 §4.2: 1100 Hz ± 38 Hz, timing ± 15 %.
        for (frequency, on_ms) in [(1062.0, 500), (1138.0, 500), (1100.0, 425), (1100.0, 575)] {
            let detections = cng(8_000, frequency, on_ms, 1).detect();
            assert_eq!(
                detections
                    .iter()
                    .map(|detection| detection.tone)
                    .collect::<Vec<_>>(),
                [FaxTone::Cng],
                "{frequency} Hz for {on_ms} ms"
            );
        }
    }

    #[test]
    fn a_tone_outside_cng_is_not_reported() {
        for (frequency, on_ms) in [
            (1200.0, 500),
            (1000.0, 500),
            (1100.0, 300),
            (1100.0, 700),
            (1400.0, 500),
        ] {
            let detections = cng(8_000, frequency, on_ms, 2).detect();
            assert!(
                detections.is_empty(),
                "{frequency} Hz for {on_ms} ms: {detections:?}"
            );
        }
    }

    #[test]
    fn ced_is_reported_once_early_in_the_tone() {
        for rate in [8_000, 16_000] {
            let mut signal = Signal::new(rate);
            signal
                .silence(200)
                .tone(&[2100.0], 8000.0, 3000, None, None)
                .silence(500);
            let detections = signal.detect();
            assert_eq!(detections.len(), 1, "{rate}: {detections:?}");
            let detection = detections[0];
            assert_eq!(detection.tone, FaxTone::Ced);
            assert!(
                (detection.frequency_hz - 2100.0).abs() < 5.0,
                "{detection:?}"
            );
            assert!(
                (150..=260).contains(&detection.start_offset_ms),
                "{detection:?}"
            );
        }
    }

    #[test]
    fn ced_is_reported_within_half_a_second_of_its_start() {
        let mut signal = Signal::new(8_000);
        signal.tone(&[2100.0], 8000.0, 3000, None, None);
        let mut detector = FaxToneDetector::new(8_000).unwrap();
        let reported_at = signal
            .samples
            .chunks(160)
            .position(|chunk| detector.process(chunk).is_some())
            .expect("CED reported");
        let reported_ms = (reported_at + 1) * 20;
        assert!(
            (CED_CONFIRM_MS as usize..=500).contains(&reported_ms),
            "{reported_ms} ms"
        );
    }

    #[test]
    fn ced_at_the_edges_of_its_tolerance_is_reported_and_outside_it_is_not() {
        for (frequency, reported) in [
            (2085.0, true),
            (2115.0, true),
            (2200.0, false),
            (1800.0, false),
        ] {
            let mut signal = Signal::new(8_000);
            signal.tone(&[frequency], 8000.0, 2600, None, None);
            assert_eq!(!signal.detect().is_empty(), reported, "{frequency} Hz");
        }
    }

    #[test]
    fn an_answer_tone_with_modulation_and_phase_reversals_is_reported_as_ced() {
        // ANSam (ITU-T V.8 §7.1.2): 2100 Hz, amplitude modulated at 15 Hz by 20 %, with the V.25
        // phase reversal every 450 ms.
        let mut signal = Signal::new(8_000);
        signal.tone(&[2100.0], 8000.0, 3300, Some((15.0, 0.2)), Some(450));
        let detections = signal.detect();
        assert_eq!(
            detections
                .iter()
                .map(|detection| detection.tone)
                .collect::<Vec<_>>(),
            [FaxTone::Ced],
            "{detections:?}"
        );
    }

    #[test]
    fn cng_then_ced_reports_both_once() {
        let mut signal = cng(8_000, 1100.0, 500, 2);
        signal.tone(&[2100.0], 8000.0, 3000, None, None);
        let tones: Vec<FaxTone> = signal
            .detect()
            .iter()
            .map(|detection| detection.tone)
            .collect();
        assert_eq!(tones, [FaxTone::Cng, FaxTone::Ced]);
    }

    #[test]
    fn dtmf_silence_and_a_quiet_tone_are_not_fax() {
        // DTMF 1 (697 + 1209 Hz), each long enough to be a CNG burst.
        let mut dtmf = Signal::new(8_000);
        for _ in 0..3 {
            dtmf.tone(&[697.0, 1209.0], 6000.0, 500, None, None)
                .silence(500);
        }
        assert!(dtmf.detect().is_empty());
        // Two tones beside CNG: 1100 Hz with 1300 Hz at the same level is not a lone tone.
        let mut pair = Signal::new(8_000);
        pair.tone(&[1100.0, 1300.0], 6000.0, 500, None, None)
            .silence(3000);
        assert!(pair.detect().is_empty());
        let mut quiet = Signal::new(8_000);
        quiet.silence(4000);
        assert!(quiet.detect().is_empty());
        // Below the energy gate (about −44 dBFS).
        let faint = cng(8_000, 1100.0, 500, 2);
        let faint = Signal {
            samples: faint.samples.iter().map(|sample| sample / 100).collect(),
            ..faint
        };
        assert!(faint.detect().is_empty());
    }

    #[test]
    fn a_rate_the_analysis_does_not_support_is_refused() {
        assert!(FaxToneDetector::new(48_000).is_err());
        assert_eq!(
            FaxToneDetector::new(16_000).unwrap().sample_rate_hz(),
            16_000
        );
    }

    #[test]
    fn the_detector_is_spent_once_both_tones_are_heard() {
        let mut signal = cng(8_000, 1100.0, 500, 1);
        signal.tone(&[2100.0], 8000.0, 1000, None, None);
        let mut detector = FaxToneDetector::new(8_000).unwrap();
        assert!(!detector.is_spent());
        for chunk in signal.samples.chunks(160) {
            detector.process(chunk);
        }
        assert!(detector.is_spent());
    }
}
