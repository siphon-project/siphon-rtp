//! The least-squares line the soak's flatness criterion is built on.
//!
//! A leak is a *trend*, and a trend is read off a fit, not off the difference between two samples:
//! under continuous churn any single `allocated` reading sits somewhere inside the engine's bounded
//! in-flight state (calls half-built, calls half-torn-down), so two readings differ by noise of the
//! same order as the leak being hunted. The slope of an ordinary least-squares line over the whole
//! steady-state series averages that noise out, and its standard error says how much to believe it.

use serde::Serialize;

/// Upper 5% points of Student's t distribution (one-sided 95%) for 1 to 30 degrees of freedom.
///
/// NIST/SEMATECH e-Handbook of Statistical Methods, section 1.3.6.7.2, "Upper critical values of
/// Student's t distribution", column 0.05.
const T_95_LOW: [f64; 30] = [
    6.314, 2.920, 2.353, 2.132, 2.015, 1.943, 1.895, 1.860, 1.833, 1.812, 1.796, 1.782, 1.771,
    1.761, 1.753, 1.746, 1.740, 1.734, 1.729, 1.725, 1.721, 1.717, 1.714, 1.711, 1.708, 1.706,
    1.703, 1.701, 1.699, 1.697,
];

/// The same table past 30 degrees of freedom, where it is printed at coarser steps: `(df, quantile)`.
const T_95_HIGH: [(usize, f64); 6] = [
    (40, 1.684),
    (50, 1.676),
    (60, 1.671),
    (80, 1.664),
    (100, 1.660),
    (120, 1.658),
];

/// From here the quantile is the standard normal's 1.645 (the table's own limit row), which Student's
/// t is within 0.001 of by 1000 degrees of freedom.
const T_95_NORMAL_FROM: usize = 1000;

/// The one-sided 95% quantile of Student's t with `degrees_of_freedom`, from the published table with
/// no new dependency. Between two printed rows it takes the row below (fewer degrees of freedom, a
/// larger quantile), so a confidence bound built on it is never tighter than the truth. `None` for 0
/// degrees of freedom, where no quantile exists.
#[must_use]
pub fn student_t_one_sided_95(degrees_of_freedom: usize) -> Option<f64> {
    match degrees_of_freedom {
        0 => None,
        1..=30 => Some(T_95_LOW[degrees_of_freedom - 1]),
        T_95_NORMAL_FROM.. => Some(1.645),
        _ => T_95_HIGH
            .iter()
            .rev()
            .find(|(row, _)| *row <= degrees_of_freedom)
            .map(|(_, quantile)| *quantile)
            .or(Some(T_95_LOW[29])),
    }
}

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

    /// The one-sided 95% upper confidence bound of the slope: `slope + t(0.95, n - 2) * standard
    /// error`. A run passes a flatness bar only when this is at or under it, so a noisy series whose
    /// point estimate happens to sit low cannot pass on luck. `None` with fewer than three points,
    /// where there is no residual to put an error bar on.
    #[must_use]
    pub fn slope_upper_bound_95(&self) -> Option<f64> {
        let quantile = student_t_one_sided_95(self.points.checked_sub(2)?)?;
        Some(self.slope + quantile * self.slope_standard_error)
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
    fn the_t_quantile_matches_the_published_one_sided_95_table() {
        // NIST/SEMATECH e-Handbook of Statistical Methods, 1.3.6.7.2, upper critical values at 0.05.
        for (degrees, published) in [
            (1, 6.314),
            (2, 2.920),
            (3, 2.353),
            (4, 2.132),
            (5, 2.015),
            (8, 1.860),
            (10, 1.812),
            (15, 1.753),
            (20, 1.725),
            (25, 1.708),
            (30, 1.697),
            (40, 1.684),
            (60, 1.671),
            (120, 1.658),
        ] {
            let quantile = student_t_one_sided_95(degrees).expect("tabulated");
            assert!(
                (quantile - published).abs() < 0.0005,
                "df {degrees}: {quantile} against {published}"
            );
        }
    }

    #[test]
    fn the_t_quantile_between_table_rows_takes_the_larger_neighbour() {
        // Rounding down in degrees of freedom rounds the quantile up, so a bound built on it is
        // never tighter than the truth.
        assert_eq!(student_t_one_sided_95(35), student_t_one_sided_95(30));
        assert_eq!(student_t_one_sided_95(45), student_t_one_sided_95(40));
        assert_eq!(student_t_one_sided_95(119), student_t_one_sided_95(100));
        assert_eq!(student_t_one_sided_95(5000), Some(1.645));
    }

    #[test]
    fn the_t_quantile_never_rises_with_more_degrees_of_freedom() {
        let mut previous = f64::INFINITY;
        for degrees in 1..2000 {
            let quantile = student_t_one_sided_95(degrees).expect("defined");
            assert!(quantile <= previous, "df {degrees}");
            previous = quantile;
        }
    }

    #[test]
    fn zero_degrees_of_freedom_have_no_quantile() {
        assert_eq!(student_t_one_sided_95(0), None);
    }

    #[test]
    fn the_upper_bound_is_the_slope_plus_t_standard_errors() {
        // Residuals alternate, so the standard error is positive and known by construction.
        let points: Vec<(f64, f64)> = (0..12)
            .map(|x| {
                let wobble = if x % 2 == 0 { 300.0 } else { -300.0 };
                (f64::from(x), 1_000.0 + 10.0 * f64::from(x) + wobble)
            })
            .collect();
        let fit = LinearFit::through(&points).expect("a line");
        let quantile = student_t_one_sided_95(10).expect("df 10");
        let bound = fit.slope_upper_bound_95().expect("a bound");
        assert!(
            (bound - (fit.slope + quantile * fit.slope_standard_error)).abs() < 1e-9,
            "{bound}"
        );
        assert!(bound > fit.slope);
    }

    #[test]
    fn two_points_leave_no_degrees_of_freedom_for_a_bound() {
        let fit = LinearFit::through(&[(0.0, 1.0), (2.0, 5.0)]).expect("a line");
        assert_eq!(fit.slope_upper_bound_95(), None);
    }

    #[test]
    fn non_finite_coordinates_define_no_line() {
        assert!(LinearFit::through(&[(0.0, 1.0), (1.0, f64::NAN)]).is_none());
        assert!(LinearFit::through(&[(0.0, 1.0), (f64::INFINITY, 2.0)]).is_none());
    }
}
