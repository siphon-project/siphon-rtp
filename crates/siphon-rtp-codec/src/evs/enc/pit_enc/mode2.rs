//! The closed-loop pitch search and the pitch lag quantisation of the LPD (MODE2) ACELP encoder
//! (TS 26.442 `lib_enc/pit_enc_fx.c`: `Mode2_pit_encode`, `Mode2_abs_pit_enc`,
//! `Mode2_delta_pit_enc` and the file-local `limit_T0_voiced2`; TS 26.445 §5.3.3.1.4).
//!
//! The reference writes the quantised lag through the pointer into the parameter array that every
//! stage advances (`Word16 **pt_indice`); here that is the array `prm` plus the running index
//! `prm_at`. The excitation of the search is read before the subframe, so it takes the whole buffer
//! plus the index of the reference's `exc` pointer (`exc_at`).
//!
//! `Overflow` and `Carry`: nothing here reads them.

use crate::evs::cnst::{L_SUBFR, PIT_MIN_16K};
use crate::evs::com::limit_t0::{inv_t0_res, limit_t0_voiced, VoicedLimits};
use crate::evs::com::math_op::i_mult2;
use crate::evs::enc::enc_gain::e_gain_closed_loop_search;
use crate::itu::basic_ops::{add, mult, shr, sub};

/// `limit_T0_voiced2`: the closed-loop search interval `(T0_min, T0_min_frac, T0_max,
/// T0_max_frac)` of the first subframe of the 9/6/6/6 and 9/6/9/6 coding models: 32 steps below
/// and 63 above the open-loop pitch `t_op[0]` (`i_subfr == 0`) or `t_op[1]`, at resolution `res`
/// (2 to 6), clamped to `[pit_min, pit_max]`.
#[must_use]
pub fn limit_t0_voiced2(
    res: i16,
    t_op: &[i16],
    pit_min: i16,
    pit_max: i16,
    i_subfr: i16,
) -> VoicedLimits {
    let mut res2 = res;
    if sub(res, 6) == 0 {
        res2 = shr(res2, 1);
    }

    // Lower-bound
    let mut temp1 = if i_subfr == 0 {
        sub(i_mult2(t_op[0], res), 32)
    } else {
        sub(i_mult2(t_op[1], res), 32)
    };

    let mut t = if sub(t_op[0], t_op[1]) < 0 {
        sub(i_mult2(t_op[0], res), 16)
    } else {
        sub(i_mult2(t_op[1], res), 16)
    };

    if sub(temp1, t) < 0 {
        temp1 = t;
    }

    let mut temp2 = mult(temp1, inv_t0_res(res2));
    if sub(res, 6) == 0 {
        temp2 = shr(temp2, 1);
    }

    let mut t0_min = temp2;
    let mut t0_min_frac = sub(temp1, i_mult2(temp2, res));

    if sub(t0_min, pit_min) < 0 {
        t0_min = pit_min;
        t0_min_frac = 0;
    }

    // Higher-bound
    temp1 = add(i_mult2(t0_min, res), add(t0_min_frac, 63));

    if t_op[0] < t_op[1] {
        t = add(i_mult2(t_op[1], res), add(15, res));
    } else {
        t = add(i_mult2(t_op[0], res), add(15, res));
    }

    if sub(temp1, t) > 0 {
        temp1 = t;
    }

    temp2 = mult(temp1, inv_t0_res(res));

    let mut t0_max = temp2;
    let mut t0_max_frac = sub(temp1, i_mult2(temp2, res));

    if sub(t0_max, pit_max) > 0 {
        t0_max = pit_max;
        t0_max_frac = sub(res, 1);

        temp1 = add(sub(i_mult2(t0_max, res), 64), res);

        temp2 = mult(temp1, inv_t0_res(res2));
        if sub(res, 6) == 0 {
            temp2 = shr(temp2, 1);
        }

        t0_min = temp2;
        t0_min_frac = sub(temp1, i_mult2(temp2, res));
    }

    (t0_min, t0_min_frac, t0_max, t0_max_frac)
}

/// `Mode2_abs_pit_enc`: the absolute coding of the pitch lag `t0 + t0_frac / res`, written to
/// `prm[*prm_at]` (which advances): the resolution is `pit_res_max` below `pit_fr2`, half of it up
/// to `pit_fr1` and integer above.
pub fn mode2_abs_pit_enc(
    t0: i16,
    t0_frac: i16,
    prm: &mut [i16],
    prm_at: &mut usize,
    pit_min: i16,
    pit_fr1: i16,
    pit_fr2: i16,
    pit_res_max: i16,
) {
    let pit_res_max_half = shr(pit_res_max, 1);

    prm[*prm_at] = if sub(t0, pit_fr2) < 0 {
        add(
            i_mult2(t0, pit_res_max),
            sub(t0_frac, i_mult2(pit_min, pit_res_max)),
        )
    } else if sub(t0, pit_fr1) < 0 {
        add(
            sub(
                add(i_mult2(t0, pit_res_max_half), t0_frac),
                i_mult2(pit_fr2, pit_res_max_half),
            ),
            i_mult2(sub(pit_fr2, pit_min), pit_res_max),
        )
    } else {
        add(
            add(
                sub(t0, pit_fr1),
                i_mult2(sub(pit_fr2, pit_min), pit_res_max),
            ),
            i_mult2(sub(pit_fr1, pit_fr2), pit_res_max_half),
        )
    };

    *prm_at += 1;
}

/// `Mode2_delta_pit_enc`: the differential coding of the pitch lag against the search minimum
/// `t0_min + t0_min_frac / t0_res`, written to `prm[*prm_at]` (which advances).
pub fn mode2_delta_pit_enc(
    t0: i16,
    t0_frac: i16,
    t0_res: i16,
    t0_min: i16,
    t0_min_frac: i16,
    prm: &mut [i16],
    prm_at: &mut usize,
) {
    // *pt_indice = (T0 - T0_min) * T0_res + T0_frac - T0_min_frac;
    prm[*prm_at] = add(i_mult2(sub(t0, t0_min), t0_res), sub(t0_frac, t0_min_frac));
    *prm_at += 1;
}

/// The closed-loop pitch of a subframe and the limits of its search (the reference's `T0_min`,
/// `T0_min_frac`, `T0_max`, `T0_max_frac`, `T0`, `T0_frac` and `T0_res` pointers): the previous
/// subframe's values on entry, this subframe's on exit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Mode2Pitch {
    pub t0_min: i16,
    pub t0_min_frac: i16,
    pub t0_max: i16,
    pub t0_max_frac: i16,
    pub t0: i16,
    pub t0_frac: i16,
    pub t0_res: i16,
}

/// The parameters of `Mode2_pit_encode` that describe the frame's pitch configuration
/// (`st->pit_*`).
#[derive(Debug, Clone, Copy)]
pub struct Mode2PitchRange {
    pub pit_min: i16,
    pub pit_fr1: i16,
    pub pit_fr1b: i16,
    pub pit_fr2: i16,
    pub pit_max: i16,
    pub pit_res_max: i16,
}

impl Mode2Pitch {
    /// Set the search limits from `limit_T0_voiced` / `limit_T0_voiced2`.
    fn set_limits(&mut self, limits: VoicedLimits) {
        (self.t0_min, self.t0_min_frac, self.t0_max, self.t0_max_frac) = limits;
    }
}

/// `Mode2_pit_encode`: close-loop pitch lag search and pitch lag quantisation of the subframe at
/// `i_subfr` for the coding model `coder_type` (0 unvoiced: no lag, 1 = 8/4/4/4, 2 = 8/5/8/5,
/// 3 = 9/6/6/6, 4 = 9/6/9/6, 8 = 8/5/5/5 and 9 = 8/0/8/0 of the channel-aware frames). The
/// quantised lag is written to `prm` at `prm_at`. `exc` / `exc_at` is the excitation with the
/// reference's pointer index (`&exc[i_subfr]` is searched), `t_op` the open-loop pitch estimates,
/// `h1` the weighted filter's impulse response (1Q14+shift) and `xn` the target.
///
/// A coding model other than those leaves the pitch untouched and writes nothing, as in the
/// reference.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn mode2_pit_encode(
    coder_type: i16,
    i_subfr: i16,
    prm: &mut [i16],
    prm_at: &mut usize,
    exc: &[i16],
    exc_at: usize,
    t_op: &[i16],
    pitch: &mut Mode2Pitch,
    h1: &[i16],
    xn: &[i16],
    range: &Mode2PitchRange,
) {
    let Mode2PitchRange {
        pit_min,
        pit_fr1,
        pit_fr1b,
        pit_fr2,
        pit_max,
        pit_res_max,
    } = *range;
    let half_res = shr(pit_res_max, 1);

    // Pitch flag
    let mut pit_flag = i_subfr;
    if sub(i_subfr, 2 * L_SUBFR) == 0 {
        pit_flag = 0;
    }

    // Limit range of pitch search, fractional pitch search and pitch quantization
    match coder_type {
        // Unvoiced coding: do nothing
        0 => {
            pitch.t0 = L_SUBFR;
            pitch.t0_frac = 0;
            pitch.t0_res = 1;
        }
        // 8/4/4/4 (EVS), 8/5/5/5 (RF all pred mode) and 8/0/8/0 (RF mode Gen pred)
        1 | 8 | 9 => {
            let nbits = match coder_type {
                1 | 9 => 4,
                _ => 5,
            };
            if i_subfr == 0 {
                pitch.set_limits(limit_t0_voiced(
                    nbits, half_res, t_op[0], 0, 1, pit_min, pit_max,
                ));
            } else {
                pitch.set_limits(limit_t0_voiced(
                    nbits,
                    half_res,
                    pitch.t0,
                    pitch.t0_frac,
                    pitch.t0_res,
                    pit_min,
                    pit_max,
                ));
            }
            pitch.t0 = e_gain_closed_loop_search(
                exc,
                exc_at,
                xn,
                h1,
                pitch.t0_min,
                pitch.t0_min_frac,
                pitch.t0_max,
                pitch.t0_max_frac,
                half_res,
                &mut pitch.t0_frac,
                &mut pitch.t0_res,
                pit_res_max,
                i_subfr,
                pit_min,
                pit_min,
                pit_fr1b,
                L_SUBFR,
            );

            if i_subfr == 0 {
                mode2_abs_pit_enc(
                    pitch.t0,
                    pitch.t0_frac,
                    prm,
                    prm_at,
                    pit_min,
                    pit_fr1b,
                    pit_min,
                    pit_res_max,
                );
            } else {
                mode2_delta_pit_enc(
                    pitch.t0,
                    pitch.t0_frac,
                    half_res,
                    pitch.t0_min,
                    pitch.t0_min_frac,
                    prm,
                    prm_at,
                );
            }
        }
        // 8/5/8/5 (EVS)
        2 => {
            if i_subfr == 0 {
                pitch.set_limits(limit_t0_voiced(
                    5, half_res, t_op[0], 0, 1, pit_min, pit_max,
                ));
            } else if i_subfr == 2 * L_SUBFR {
                pitch.set_limits(limit_t0_voiced(
                    5, half_res, t_op[1], 0, 1, pit_min, pit_max,
                ));
            } else {
                pitch.set_limits(limit_t0_voiced(
                    5,
                    half_res,
                    pitch.t0,
                    pitch.t0_frac,
                    pitch.t0_res,
                    pit_min,
                    pit_max,
                ));
            }
            pitch.t0 = e_gain_closed_loop_search(
                exc,
                exc_at,
                xn,
                h1,
                pitch.t0_min,
                pitch.t0_min_frac,
                pitch.t0_max,
                pitch.t0_max_frac,
                half_res,
                &mut pitch.t0_frac,
                &mut pitch.t0_res,
                pit_res_max,
                pit_flag,
                pit_min,
                pit_min,
                pit_fr1b,
                L_SUBFR,
            );

            if pit_flag == 0 {
                mode2_abs_pit_enc(
                    pitch.t0,
                    pitch.t0_frac,
                    prm,
                    prm_at,
                    pit_min,
                    pit_fr1b,
                    pit_min,
                    pit_res_max,
                );
            } else {
                mode2_delta_pit_enc(
                    pitch.t0,
                    pitch.t0_frac,
                    half_res,
                    pitch.t0_min,
                    pitch.t0_min_frac,
                    prm,
                    prm_at,
                );
            }
        }
        // 9/6/6/6 (HRs - VC) and 9/6/9/6 (AMRWB)
        3 | 4 => {
            let mut pit_res_max2 = pit_res_max;
            if sub(pit_min, PIT_MIN_16K) == 0 {
                pit_res_max2 = shr(pit_res_max, 1);
            }

            let first = if coder_type == 3 {
                i_subfr == 0
            } else {
                i_subfr == 0 || sub(i_subfr, 2 * L_SUBFR) == 0
            };
            if first {
                pitch.set_limits(limit_t0_voiced2(
                    pit_res_max2,
                    t_op,
                    pit_min,
                    pit_max,
                    i_subfr,
                ));
            } else {
                pitch.set_limits(limit_t0_voiced(
                    6,
                    pit_res_max2,
                    pitch.t0,
                    0,
                    1,
                    pit_min,
                    pit_max,
                ));
            }
            // the 9/6/6/6 model searches with `i_subfr`, the 9/6/9/6 one with `pit_flag`
            let search_flag = if coder_type == 3 { i_subfr } else { pit_flag };
            pitch.t0 = e_gain_closed_loop_search(
                exc,
                exc_at,
                xn,
                h1,
                pitch.t0_min,
                pitch.t0_min_frac,
                pitch.t0_max,
                pitch.t0_max_frac,
                pit_res_max2,
                &mut pitch.t0_frac,
                &mut pitch.t0_res,
                pit_res_max,
                search_flag,
                pit_min,
                pit_fr2,
                pit_fr1,
                L_SUBFR,
            );

            if search_flag == 0 {
                // 1st (/3rd/5th) subframe
                mode2_abs_pit_enc(
                    pitch.t0,
                    pitch.t0_frac,
                    prm,
                    prm_at,
                    pit_min,
                    pit_fr1,
                    pit_fr2,
                    pit_res_max,
                );
            } else {
                mode2_delta_pit_enc(
                    pitch.t0,
                    pitch.t0_frac,
                    pit_res_max2,
                    pitch.t0_min,
                    pitch.t0_min_frac,
                    prm,
                    prm_at,
                );
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_absolute_lag_code_has_three_resolution_regions() {
        let mut prm = [0i16; 3];
        let mut at = 0;
        // below pit_fr2: resolution 4, from pit_min
        mode2_abs_pit_enc(40, 3, &mut prm, &mut at, 34, 160, 92, 4);
        // between pit_fr2 and pit_fr1: resolution 2
        mode2_abs_pit_enc(100, 1, &mut prm, &mut at, 34, 160, 92, 4);
        // above pit_fr1: integer
        mode2_abs_pit_enc(170, 0, &mut prm, &mut at, 34, 160, 92, 4);
        assert_eq!(at, 3);
        assert_eq!(prm[0], 40 * 4 + 3 - 34 * 4);
        assert_eq!(prm[1], (100 * 2 + 1) - 92 * 2 + (92 - 34) * 4);
        assert_eq!(prm[2], (170 - 160) + (92 - 34) * 4 + (160 - 92) * 2);
    }

    #[test]
    fn the_delta_lag_code_counts_steps_from_the_search_minimum() {
        let mut prm = [0i16; 2];
        let mut at = 1;
        mode2_delta_pit_enc(60, 2, 4, 57, 1, &mut prm, &mut at);
        assert_eq!(at, 2);
        assert_eq!(prm, [0, (60 - 57) * 4 + 2 - 1]);
    }

    #[test]
    fn the_unvoiced_model_fixes_the_lag_to_the_subframe_length_and_writes_nothing() {
        let mut prm = [7i16; 2];
        let mut at = 0;
        let mut pitch = Mode2Pitch::default();
        let range = Mode2PitchRange {
            pit_min: 34,
            pit_fr1: 160,
            pit_fr1b: 160,
            pit_fr2: 92,
            pit_max: 231,
            pit_res_max: 4,
        };
        mode2_pit_encode(
            0, 0, &mut prm, &mut at, &[0; 1], 0, &[0; 3], &mut pitch, &[0; 64], &[0; 64], &range,
        );
        assert_eq!((pitch.t0, pitch.t0_frac, pitch.t0_res), (64, 0, 1));
        assert_eq!((at, prm), (0, [7, 7]));
    }

    #[test]
    fn the_first_subframe_interval_follows_the_open_loop_pitch() {
        // res 4, pitch 100: the lower bound is the larger of 4 * pitch - 32 and 4 * (the smaller
        // open-loop pitch) - 16, the upper bound the smaller of the lower bound + 63 and
        // 4 * (the larger open-loop pitch) + 15 + res
        let (t0_min, t0_min_frac, t0_max, t0_max_frac) =
            limit_t0_voiced2(4, &[100, 100, 100], 34, 231, 0);
        assert_eq!(i32::from(t0_min) * 4 + i32::from(t0_min_frac), 400 - 16);
        assert_eq!(i32::from(t0_max) * 4 + i32::from(t0_max_frac), 400 + 15 + 4);
    }

    #[test]
    fn the_first_subframe_interval_is_clamped_to_the_pitch_range() {
        let (t0_min, t0_min_frac, _, _) = limit_t0_voiced2(4, &[34, 34, 34], 34, 231, 0);
        assert_eq!((t0_min, t0_min_frac), (34, 0));
        let (_, _, t0_max, t0_max_frac) = limit_t0_voiced2(4, &[231, 231, 231], 34, 231, 0);
        assert_eq!((t0_max, t0_max_frac), (231, 3));
    }
}
