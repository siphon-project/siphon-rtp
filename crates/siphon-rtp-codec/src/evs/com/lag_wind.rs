//! Lag windowing of autocorrelations (TS 26.442 `lib_com/lag_wind.c`; TS 26.445 §5.1.9.2).
//!
//! `lag_wind` and the encoder's `adapt_lag_wind`, which picks the strength from the open-loop
//! pitch.

use crate::evs::rom::{
    LAG_WINDOW_12K8, LAG_WINDOW_16K, LAG_WINDOW_25K6, LAG_WINDOW_32K, LAG_WINDOW_48K, LAG_WINDOW_8K,
};
use crate::itu::basic_ops::sub;
use crate::itu::oper_32b::{l_extract, mpy_32};

/// `kLagWinThGain1`: 0.6 in Q15.
const K_LAG_WIN_TH_GAIN1: i16 = 19661;
/// `kLagWinThGain2`: 0.3 in Q15.
const K_LAG_WIN_TH_GAIN2: i16 = 9830;

/// `LAGW_WEAK` (the reference's lag-window strength enum, `lib_com/cnst_fx.h`).
pub const LAGW_WEAK: i16 = 0;
/// `LAGW_MEDIUM`.
pub const LAGW_MEDIUM: i16 = 1;
/// `LAGW_STRONG`.
pub const LAGW_STRONG: i16 = 2;

/// `lag_wind`: multiply the autocorrelations `r[1..=m]` (DPF `r_h`/`r_l`) by the lag window of
/// sampling rate `sr` and `strength`. A rate the reference has no window for (it asserts) leaves
/// `r` untouched, as the reference's release build returns there.
pub fn lag_wind(r_h: &mut [i16], r_l: &mut [i16], m: i16, sr: i32, strength: i16) {
    let s = usize::try_from(strength).unwrap_or(0).min(2);
    let (wnd_h, wnd_l): (&[i16; 16], &[i16; 16]) = match sr {
        8000 => (&LAG_WINDOW_8K[0], &LAG_WINDOW_8K[1]),
        12800 => (&LAG_WINDOW_12K8[s][0], &LAG_WINDOW_12K8[s][1]),
        16000 => (&LAG_WINDOW_16K[s][0], &LAG_WINDOW_16K[s][1]),
        24000 | 25600 => (&LAG_WINDOW_25K6[s][0], &LAG_WINDOW_25K6[s][1]),
        32000 => (&LAG_WINDOW_32K[s][0], &LAG_WINDOW_32K[s][1]),
        48000 => (&LAG_WINDOW_48K[0], &LAG_WINDOW_48K[1]),
        _ => return,
    };
    // every window has 16 lags (the reference asserts m <= 16)
    let m = usize::try_from(m).unwrap_or(0).min(16);
    for i in 1..=m {
        let tmp = mpy_32(r_h[i], r_l[i], wnd_h[i - 1], wnd_l[i - 1]);
        (r_h[i], r_l[i]) = l_extract(tmp);
    }
}

/// `adapt_lag_wind`: [`lag_wind`] with the strength chosen from the open-loop pitch lag `top` and
/// pitch gain `tnc` (Q15): a short lag with a good gain gets the strongest window, a long lag the
/// weakest.
pub fn adapt_lag_wind(r_h: &mut [i16], r_l: &mut [i16], m: i16, top: i16, tnc: i16, sr: i32) {
    let pitch_lag = top;
    let pitch_gain = tnc;

    let strength = if sub(pitch_lag, 80) < 0 {
        if sub(pitch_gain, K_LAG_WIN_TH_GAIN1) <= 0 {
            LAGW_MEDIUM
        } else {
            LAGW_STRONG
        }
    } else if sub(pitch_lag, 160) < 0 {
        if sub(pitch_gain, K_LAG_WIN_TH_GAIN2) <= 0 {
            LAGW_WEAK
        } else {
            LAGW_MEDIUM
        }
    } else {
        LAGW_WEAK
    };

    lag_wind(r_h, r_l, m, sr, strength);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn windowed(top: i16, tnc: i16) -> ([i16; 17], [i16; 17]) {
        let mut r_h = [1000i16; 17];
        let mut r_l = [100i16; 17];
        adapt_lag_wind(&mut r_h, &mut r_l, 16, top, tnc, 12800);
        (r_h, r_l)
    }

    fn with_strength(strength: i16) -> ([i16; 17], [i16; 17]) {
        let mut r_h = [1000i16; 17];
        let mut r_l = [100i16; 17];
        lag_wind(&mut r_h, &mut r_l, 16, 12800, strength);
        (r_h, r_l)
    }

    #[test]
    fn short_lag_picks_strong_unless_the_gain_is_low() {
        assert_eq!(windowed(79, 19662), with_strength(LAGW_STRONG));
        assert_eq!(windowed(79, 19661), with_strength(LAGW_MEDIUM));
    }

    #[test]
    fn medium_lag_picks_medium_unless_the_gain_is_low() {
        assert_eq!(windowed(80, 9831), with_strength(LAGW_MEDIUM));
        assert_eq!(windowed(159, 9830), with_strength(LAGW_WEAK));
    }

    #[test]
    fn long_lag_is_always_weak() {
        assert_eq!(windowed(160, 32767), with_strength(LAGW_WEAK));
    }

    #[test]
    fn the_zero_lag_is_left_alone() {
        let (r_h, r_l) = windowed(100, 20000);
        assert_eq!((r_h[0], r_l[0]), (1000, 100));
        assert_ne!(r_h[16], 1000);
    }
}
