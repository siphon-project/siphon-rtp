//! The least-squares line the soak's flatness criterion is built on.
//!
//! A leak is a *trend*, and a trend is read off a fit, not off the difference between two samples:
//! under continuous churn any single `allocated` reading sits somewhere inside the engine's bounded
//! in-flight state (calls half-built, calls half-torn-down), so two readings differ by noise of the
//! same order as the leak being hunted. The slope of an ordinary least-squares line over the whole
//! steady-state series averages that noise out, and its standard error says how much to believe it.

use serde::Serialize;

/// An ordinary least-squares line `y = intercept + slope * x` through a series of points.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct LinearFit {
    /// Change in `y` per unit of `x`.
    pub slope: f64,
    /// `y` at `x = 0`.
    pub intercept: f64,
    /// Standard error of [`Self::slope`], in the same unit. `0.0` when there are too few points to
    /// estimate one (a line through two points has no residual).
    pub slope_standard_error: f64,
    /// Points the line was fitted through.
    pub points: usize,
}

impl LinearFit {
    /// Fit a line through `points` given as `(x, y)`.
    ///
    /// `None` when no line is defined: fewer than two points, a non-finite coordinate, or every `x`
    /// the same (a vertical line has no slope). The caller must treat that as "cannot judge", never
    /// as "flat".
    #[must_use]
    pub fn through(points: &[(f64, f64)]) -> Option<Self> {
        let count = points.len();
        if count < 2 || points.iter().any(|(x, y)| !x.is_finite() || !y.is_finite()) {
            return None;
        }
        let n = count as f64;
        let mean_x = points.iter().map(|(x, _)| x).sum::<f64>() / n;
        let mean_y = points.iter().map(|(_, y)| y).sum::<f64>() / n;
        let sum_xx: f64 = points.iter().map(|(x, _)| (x - mean_x).powi(2)).sum();
        if sum_xx <= f64::EPSILON {
            return None;
        }
        let sum_xy: f64 = points
            .iter()
            .map(|(x, y)| (x - mean_x) * (y - mean_y))
            .sum();
        let slope = sum_xy / sum_xx;
        let intercept = mean_y - slope * mean_x;

        let slope_standard_error = if count > 2 {
            let residual: f64 = points
                .iter()
                .map(|(x, y)| (y - (intercept + slope * x)).powi(2))
                .sum();
            ((residual / (n - 2.0)) / sum_xx).sqrt()
        } else {
            0.0
        };

        Some(Self {
            slope,
            intercept,
            slope_standard_error,
            points: count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_an_exact_line() {
        let points: Vec<(f64, f64)> = (0..10)
            .map(|x| (f64::from(x), 100.0 + 3.0 * f64::from(x)))
            .collect();
        let fit = LinearFit::through(&points).expect("a line");
        assert!((fit.slope - 3.0).abs() < 1e-9, "slope {}", fit.slope);
        assert!((fit.intercept - 100.0).abs() < 1e-9);
        assert!(
            fit.slope_standard_error < 1e-9,
            "no residual on an exact line"
        );
        assert_eq!(fit.points, 10);
    }

    #[test]
    fn a_constant_series_has_zero_slope() {
        let points: Vec<(f64, f64)> = (0..8).map(|x| (f64::from(x), 5_000_000.0)).collect();
        let fit = LinearFit::through(&points).expect("a line");
        assert!(fit.slope.abs() < 1e-9);
    }

    #[test]
    fn a_decreasing_series_has_a_negative_slope() {
        let points = [(0.0, 10.0), (1.0, 8.0), (2.0, 6.0), (3.0, 4.0)];
        let fit = LinearFit::through(&points).expect("a line");
        assert!((fit.slope + 2.0).abs() < 1e-9);
    }

    #[test]
    fn noise_around_a_flat_level_averages_to_a_small_slope() {
        // Alternating +/- 1000 around 1_000_000: any two adjacent points differ by 2000, but the
        // trend is nil, which is the whole reason the criterion fits instead of differencing.
        let points: Vec<(f64, f64)> = (0..40)
            .map(|x| {
                let wobble = if x % 2 == 0 { 1_000.0 } else { -1_000.0 };
                (f64::from(x), 1_000_000.0 + wobble)
            })
            .collect();
        let fit = LinearFit::through(&points).expect("a line");
        assert!(fit.slope.abs() < 20.0, "slope {}", fit.slope);
        assert!(fit.slope_standard_error > 0.0, "noise gives an error bar");
    }

    #[test]
    fn a_leak_under_noise_is_still_a_clear_positive_slope() {
        // 500 bytes per x on top of +/- 2000 noise.
        let points: Vec<(f64, f64)> = (0..40)
            .map(|x| {
                let wobble = if x % 2 == 0 { 2_000.0 } else { -2_000.0 };
                (f64::from(x), 1_000_000.0 + 500.0 * f64::from(x) + wobble)
            })
            .collect();
        let fit = LinearFit::through(&points).expect("a line");
        assert!((fit.slope - 500.0).abs() < 60.0, "slope {}", fit.slope);
    }

    #[test]
    fn two_points_give_a_line_with_no_error_estimate() {
        let fit = LinearFit::through(&[(0.0, 1.0), (2.0, 5.0)]).expect("a line");
        assert!((fit.slope - 2.0).abs() < 1e-9);
        assert_eq!(fit.slope_standard_error, 0.0);
    }

    #[test]
    fn too_few_or_degenerate_points_define_no_line() {
        assert!(LinearFit::through(&[]).is_none());
        assert!(LinearFit::through(&[(1.0, 1.0)]).is_none());
        assert!(
            LinearFit::through(&[(1.0, 1.0), (1.0, 9.0)]).is_none(),
            "a vertical line has no slope"
        );
    }

    #[test]
    fn non_finite_coordinates_define_no_line() {
        assert!(LinearFit::through(&[(0.0, 1.0), (1.0, f64::NAN)]).is_none());
        assert!(LinearFit::through(&[(0.0, 1.0), (f64::INFINITY, 2.0)]).is_none());
    }
}
