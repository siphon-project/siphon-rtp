//! TS 26.442 `lib_enc/gp_clip_fx.c`: gain of pitch clipping memory (initialisation) and the ISF
//! distance test of the AMR-WB IO quantizer.

use crate::evs::cnst::{ACELP_6K60, ACELP_8K85, M};
use crate::itu::basic_ops::{extract_h, l_mac, l_mult, sub};

/// `DIST_ISF_MAX_IO`: 150 Hz (6400 Hz = 16384).
const DIST_ISF_MAX_IO: i16 = 384;
/// `DIST_ISF_MAX`: 120 Hz (6400 Hz = 16384).
const DIST_ISF_MAX: i16 = 307;
/// `GAIN_PIT_MIN`: 0.6 in Q14.
const GAIN_PIT_MIN: i16 = 9830;

/// `init_gp_clip_fx`: initialise the memory of the gain of pitch clipping algorithm.
pub fn init_gp_clip(mem: &mut [i16]) {
    mem[0] = DIST_ISF_MAX;
    mem[1] = GAIN_PIT_MIN;
    mem[2] = 0;
    mem[3] = 0;
    mem[4] = 0;
    mem[5] = 13107; // 0.8, Q14
}

/// `gp_clip_test_isf_fx`: low-pass filter the minimum distance between neighbouring ISFs (the
/// resonance check of the pitch gain clipping algorithm) into `mem[0]`, capped at 150 Hz for the
/// 6.60 and 8.85 kbit/s AMR-WB IO modes and 120 Hz otherwise. `opt_amr_wb == 1` leaves the last
/// ISF (the reflection coefficient) out of the minimum.
pub fn gp_clip_test_isf(core_brate: i32, isf: &[i16], mem: &mut [i16], opt_amr_wb: i16) {
    let mut dist_min = sub(isf[1], isf[0]);

    let mut m = M;
    if sub(opt_amr_wb, 1) == 0 {
        m = M - 1;
    }

    for i in 2..m as usize {
        let dist = sub(isf[i], isf[i - 1]);
        dist_min = dist.min(dist_min);
    }

    let mut dist = extract_h(l_mac(l_mult(26214, mem[0]), 6554, dist_min));

    if core_brate == i32::from(ACELP_6K60) || core_brate == i32::from(ACELP_8K85) {
        dist = dist.min(DIST_ISF_MAX_IO);
    } else {
        dist = dist.min(DIST_ISF_MAX);
    }
    mem[0] = dist;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ISFs 100 apart, with one pair `gap` apart.
    fn isfs_with_gap(gap: i16) -> [i16; 16] {
        let mut isf = [0i16; 16];
        for (i, value) in isf.iter_mut().enumerate() {
            *value = 100 * i as i16;
        }
        for value in &mut isf[6..] {
            *value -= 100 - gap;
        }
        isf
    }

    #[test]
    fn the_distance_memory_follows_the_smallest_isf_gap_and_the_mode_cap() {
        // 0.8 * mem + 0.2 * gap, with the 150 Hz cap in the 6.60 and 8.85 kbit/s modes
        let mut mem = [16384i16, 0, 0, 0, 0, 0];
        gp_clip_test_isf(12650, &isfs_with_gap(10), &mut mem, 1);
        assert_eq!(mem[0], DIST_ISF_MAX);
        let mut mem = [16384i16, 0, 0, 0, 0, 0];
        gp_clip_test_isf(6600, &isfs_with_gap(10), &mut mem, 1);
        assert_eq!(mem[0], DIST_ISF_MAX_IO);
        let mut mem = [100i16, 0, 0, 0, 0, 0];
        gp_clip_test_isf(12650, &isfs_with_gap(10), &mut mem, 1);
        assert_eq!(mem[0], 81); // 0.8 * 100 + 0.2 * 10 = 82, truncated by extract_h
    }

    #[test]
    fn the_reflection_coefficient_is_only_a_candidate_outside_amr_wb_io() {
        let mut isf = isfs_with_gap(100);
        isf[15] = isf[14] + 1;
        let (mut wide, mut narrow) = ([100i16; 6], [100i16; 6]);
        gp_clip_test_isf(12650, &isf, &mut wide, 1);
        gp_clip_test_isf(12650, &isf, &mut narrow, 0);
        assert!(narrow[0] < wide[0]);
    }

    #[test]
    fn initialises_the_six_memory_words() {
        let mut mem = [i16::MAX; 6];
        init_gp_clip(&mut mem);
        assert_eq!(mem, [DIST_ISF_MAX, GAIN_PIT_MIN, 0, 0, 0, 13107]);
    }
}
