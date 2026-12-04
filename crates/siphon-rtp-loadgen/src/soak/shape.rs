//! The call shapes a soak churns, and the weighted mix that picks between them.
//!
//! A shape is a *topology the PBX core actually builds*, not a codec: each one takes a different
//! path through the engine (in-kernel-style relay, userspace transcode actor, SRTP crypto bridge,
//! SRTP transcode, conference mixer, DTLS terminator), allocates different per-call state, and so
//! can leak different things. The mix therefore has to cover them all, and cover them
//! *deterministically*: a random pick over a short run can miss a shape entirely and then pass
//! without ever having exercised it.

use std::fmt;

use serde::Serialize;

use crate::runner::LoadgenError;

/// One kind of call the soak sets up, drives media through, and tears down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Shape {
    /// Plain relay, G.711: PCMU on odd calls, PCMA on even ones.
    Relay,
    /// G.711 to Opus: the userspace transcode actor with an always-available codec.
    TranscodeOpus,
    /// G.711 to AMR-WB: the VoLTE transcode (needs the `amr` build feature).
    TranscodeAmrWb,
    /// G.711 to EVS: the same transcode with the EVS codec (needs the `evs` build feature).
    TranscodeEvs,
    /// SDES-SRTP on both legs, each under its own keys: the crypto bridge re-keying (transcrypt).
    SdesTranscrypt,
    /// SDES-SRTP caller to a plain callee: the crypto bridge terminating one side.
    SdesToPlain,
    /// A conference room: N plain seats join, hold, one leaves and rejoins, then all leave.
    Conference,
    /// DTLS-SRTP caller (a real handshake) to a plain callee: the DTLS terminator.
    DtlsToPlain,
}

impl Shape {
    /// Every shape, in a fixed order.
    pub const ALL: [Self; 8] = [
        Self::Relay,
        Self::TranscodeOpus,
        Self::TranscodeAmrWb,
        Self::TranscodeEvs,
        Self::SdesTranscrypt,
        Self::SdesToPlain,
        Self::Conference,
        Self::DtlsToPlain,
    ];

    /// The name used on the command line and in the report.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::TranscodeOpus => "transcode-opus",
            Self::TranscodeAmrWb => "transcode-amr-wb",
            Self::TranscodeEvs => "transcode-evs",
            Self::SdesTranscrypt => "sdes-transcrypt",
            Self::SdesToPlain => "sdes-to-plain",
            Self::Conference => "conference",
            Self::DtlsToPlain => "dtls-to-plain",
        }
    }

    /// Parse a command-line name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|shape| shape.name() == name)
    }

    /// Whether this build can run the shape. AMR-WB and EVS depend on the build: their codecs are
    /// behind the `amr` and `evs` features for licensing reasons, and the engine refuses the call
    /// cleanly without them.
    #[must_use]
    pub fn available(self) -> bool {
        match self {
            Self::TranscodeAmrWb => cfg!(feature = "amr"),
            Self::TranscodeEvs => cfg!(feature = "evs"),
            _ => true,
        }
    }

    /// The weight the shape has when `--soak-mix` is not given. The PBX core is mostly plain and
    /// transcoded calls, so those dominate; the heavier shapes are still hit constantly.
    #[must_use]
    pub fn default_weight(self) -> u32 {
        match self {
            Self::Relay => 4,
            Self::TranscodeOpus
            | Self::TranscodeAmrWb
            | Self::TranscodeEvs
            | Self::SdesTranscrypt => 2,
            Self::SdesToPlain => 2,
            Self::Conference | Self::DtlsToPlain => 1,
        }
    }

    /// Index into per-shape tables.
    #[must_use]
    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|candidate| *candidate == self)
            .unwrap_or(0)
    }
}

impl fmt::Display for Shape {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// A weighted choice of shapes, expanded into a fixed schedule.
///
/// Call `n` of the soak runs `schedule[n % schedule.len()]`. The schedule interleaves the shapes
/// rather than listing each one's weight in a block, so a shape's calls are spread across the cycle
/// and any window of `schedule.len()` consecutive calls contains exactly the configured proportions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapeMix {
    schedule: Vec<Shape>,
}

impl ShapeMix {
    /// The default mix: every available shape at its default weight.
    #[must_use]
    pub fn standard() -> Self {
        let weights = Shape::ALL
            .into_iter()
            .filter(|shape| shape.available())
            .map(|shape| (shape, shape.default_weight()))
            .collect::<Vec<_>>();
        Self::weighted(&weights)
    }

    /// Build a mix from `(shape, weight)` pairs. A zero weight drops the shape; a shape named twice
    /// has its weights added.
    #[must_use]
    pub fn weighted(weights: &[(Shape, u32)]) -> Self {
        let mut totals = [0u32; Shape::ALL.len()];
        for (shape, weight) in weights {
            totals[shape.index()] = totals[shape.index()].saturating_add(*weight);
        }
        let rounds = totals.iter().copied().max().unwrap_or(0);
        let mut schedule = Vec::new();
        for round in 0..rounds {
            for shape in Shape::ALL {
                if totals[shape.index()] > round {
                    schedule.push(shape);
                }
            }
        }
        Self { schedule }
    }

    /// Parse `relay=4,transcode-opus=2,...`. Refuses an unknown name, a bad weight, and a shape this
    /// build cannot run, so a typo or a missing feature fails at start rather than silently thinning
    /// the mix.
    pub fn parse(text: &str) -> Result<Self, LoadgenError> {
        let mut weights = Vec::new();
        for entry in text
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
        {
            let (name, weight) = match entry.split_once('=') {
                Some((name, weight)) => (name.trim(), weight.trim()),
                None => (entry, "1"),
            };
            let shape = Shape::from_name(name).ok_or_else(|| {
                LoadgenError::InvalidPlan(format!(
                    "unknown call shape {name:?} (known: {})",
                    Shape::ALL.map(Shape::name).join(", ")
                ))
            })?;
            let weight: u32 = weight.parse().map_err(|_| {
                LoadgenError::InvalidPlan(format!("bad weight {weight:?} for shape {name}"))
            })?;
            if weight > 0 && !shape.available() {
                return Err(LoadgenError::InvalidPlan(format!(
                    "shape {name} is not available in this build (rebuild with --features amr)"
                )));
            }
            weights.push((shape, weight));
        }
        let mix = Self::weighted(&weights);
        if mix.is_empty() {
            return Err(LoadgenError::InvalidPlan(
                "the call mix names no shape with a positive weight".into(),
            ));
        }
        Ok(mix)
    }

    /// The shape call number `call` runs.
    #[must_use]
    pub fn pick(&self, call: u64) -> Option<Shape> {
        if self.schedule.is_empty() {
            return None;
        }
        self.schedule
            .get((call % self.schedule.len() as u64) as usize)
            .copied()
    }

    /// Whether the mix has no shape in it.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.schedule.is_empty()
    }

    /// The distinct shapes in the mix, in [`Shape::ALL`] order.
    #[must_use]
    pub fn shapes(&self) -> Vec<Shape> {
        Shape::ALL
            .into_iter()
            .filter(|shape| self.schedule.contains(shape))
            .collect()
    }

    /// Calls in one full cycle of the schedule.
    #[must_use]
    pub fn cycle_len(&self) -> usize {
        self.schedule.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_shape_name_round_trips() {
        for shape in Shape::ALL {
            assert_eq!(Shape::from_name(shape.name()), Some(shape));
            assert_eq!(shape.to_string(), shape.name());
        }
        assert_eq!(Shape::from_name("nonsense"), None);
    }

    #[test]
    fn shape_indices_are_unique_and_dense() {
        let indices: Vec<usize> = Shape::ALL.into_iter().map(Shape::index).collect();
        assert_eq!(indices, (0..Shape::ALL.len()).collect::<Vec<_>>());
    }

    #[test]
    fn evs_is_available_exactly_when_the_feature_is_built() {
        assert_eq!(Shape::TranscodeEvs.available(), cfg!(feature = "evs"));
    }

    #[test]
    fn amr_wb_is_available_exactly_when_the_feature_is_built() {
        assert_eq!(Shape::TranscodeAmrWb.available(), cfg!(feature = "amr"));
        assert!(Shape::Relay.available());
        assert!(Shape::DtlsToPlain.available());
    }

    #[test]
    fn one_full_cycle_holds_each_shape_exactly_its_weight_times() {
        let mix = ShapeMix::weighted(&[
            (Shape::Relay, 4),
            (Shape::Conference, 1),
            (Shape::SdesToPlain, 2),
        ]);
        assert_eq!(mix.cycle_len(), 7);
        let count = |wanted: Shape| {
            (0..mix.cycle_len() as u64)
                .filter(|call| mix.pick(*call) == Some(wanted))
                .count()
        };
        assert_eq!(count(Shape::Relay), 4);
        assert_eq!(count(Shape::SdesToPlain), 2);
        assert_eq!(count(Shape::Conference), 1);
        assert_eq!(count(Shape::DtlsToPlain), 0);
    }

    #[test]
    fn the_first_cycle_reaches_every_shape_in_the_mix() {
        // The point of a schedule over a random pick: a short run is guaranteed to touch all of them.
        let mix = ShapeMix::standard();
        let first_cycle: Vec<Shape> = (0..mix.cycle_len() as u64)
            .filter_map(|call| mix.pick(call))
            .collect();
        for shape in mix.shapes() {
            assert!(first_cycle.contains(&shape), "{shape} missing");
        }
    }

    #[test]
    fn the_schedule_repeats_with_the_cycle() {
        let mix = ShapeMix::weighted(&[(Shape::Relay, 2), (Shape::Conference, 1)]);
        let cycle = mix.cycle_len() as u64;
        for call in 0..cycle {
            assert_eq!(mix.pick(call), mix.pick(call + cycle));
        }
    }

    #[test]
    fn heavy_shapes_are_interleaved_rather_than_blocked() {
        let mix = ShapeMix::weighted(&[(Shape::Relay, 3), (Shape::Conference, 3)]);
        let first_three: Vec<Shape> = (0..3).filter_map(|call| mix.pick(call)).collect();
        assert!(
            first_three.contains(&Shape::Conference),
            "the second shape appears inside the first rounds: {first_three:?}"
        );
    }

    #[test]
    fn an_empty_mix_picks_nothing() {
        let mix = ShapeMix::weighted(&[]);
        assert!(mix.is_empty());
        assert_eq!(mix.pick(0), None);
        assert_eq!(mix.cycle_len(), 0);
    }

    #[test]
    fn a_zero_weight_drops_the_shape_and_repeats_add_up() {
        let mix = ShapeMix::weighted(&[
            (Shape::Relay, 0),
            (Shape::Conference, 1),
            (Shape::Conference, 1),
        ]);
        assert_eq!(mix.shapes(), vec![Shape::Conference]);
        assert_eq!(mix.cycle_len(), 2);
    }

    #[test]
    fn parses_a_mix_and_defaults_a_bare_name_to_weight_one() {
        let mix = ShapeMix::parse("relay=2, conference").expect("mix");
        assert_eq!(mix.cycle_len(), 3);
        assert_eq!(mix.shapes(), vec![Shape::Relay, Shape::Conference]);
    }

    #[test]
    fn parsing_refuses_unknown_names_bad_weights_and_empty_mixes() {
        assert!(ShapeMix::parse("relay=2,bogus=1").is_err());
        assert!(ShapeMix::parse("relay=lots").is_err());
        assert!(ShapeMix::parse("").is_err());
        assert!(ShapeMix::parse("relay=0").is_err());
    }

    #[cfg(not(feature = "amr"))]
    #[test]
    fn parsing_refuses_amr_wb_on_a_build_without_the_codec() {
        let error = ShapeMix::parse("transcode-amr-wb=1").expect_err("unavailable");
        assert!(error.to_string().contains("not available"), "{error}");
        // A zero weight is not a request for it.
        assert!(ShapeMix::parse("relay=1,transcode-amr-wb=0").is_ok());
    }

    #[test]
    fn the_standard_mix_covers_every_available_shape() {
        let mix = ShapeMix::standard();
        let expected: Vec<Shape> = Shape::ALL
            .into_iter()
            .filter(|shape| shape.available())
            .collect();
        assert_eq!(mix.shapes(), expected);
    }
}
