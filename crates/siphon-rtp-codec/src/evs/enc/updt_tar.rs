//! Target update for the codebook search (TS 26.442 `lib_enc/updt_tar_fx.c`).

use crate::itu::basic_ops::{extract_h, l_msu, l_mult, l_shl};

/// One sample of `updt_tar_fx`: `x - gain * y`, `x` in Q(n) and `gain` in Q14 (so `x2` is in Q(n)).
#[inline]
fn updated(x: i16, y: i16, gain: i16) -> i16 {
    // x2[i] = x[i] - gain*y[i];
    let mut l_tmp = l_mult(x, 16384);
    l_tmp = l_msu(l_tmp, y, gain);
    extract_h(l_shl(l_tmp, 1))
}

/// `updt_tar_fx`: the new target `x2 = x - gain * y` (`y` the filtered adaptive codebook vector,
/// `gain` its Q14 gain) over `l` samples.
pub fn updt_tar(x: &[i16], x2: &mut [i16], y: &[i16], gain: i16, l: i16) {
    for i in 0..l.max(0) as usize {
        x2[i] = updated(x[i], y[i], gain);
    }
}

/// [`updt_tar`] with the call the reference makes in `inov_enc_fx.c` (`updt_tar_fx(cn, cn, ..)`):
/// the target is updated where it stands.
pub fn updt_tar_in_place(x: &mut [i16], y: &[i16], gain: i16, l: i16) {
    for i in 0..l.max(0) as usize {
        x[i] = updated(x[i], y[i], gain);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_adaptive_contribution_is_subtracted_at_q14() {
        let x = [1000, -2000, 30000];
        let y = [500, 500, -30000];
        let mut x2 = [0; 3];
        // gain 0.5 in Q14: 1000 - 250, -2000 - 250, 30000 + 15000 saturates
        updt_tar(&x, &mut x2, &y, 8192, 3);
        assert_eq!(x2, [750, -2250, 32767]);
    }

    #[test]
    fn in_place_matches_the_separate_output() {
        let x = [123, -4567, 8910, -32768, 32767];
        let y = [-2000, 31000, -32768, 5, 700];
        let mut separate = [0; 5];
        updt_tar(&x, &mut separate, &y, 12000, 5);
        let mut in_place = x;
        updt_tar_in_place(&mut in_place, &y, 12000, 5);
        assert_eq!(in_place, separate);
    }

    #[test]
    fn only_the_first_l_samples_are_written() {
        let mut x2 = [9; 4];
        updt_tar(&[1, 2, 3, 4], &mut x2, &[0; 4], 0, 2);
        assert_eq!(x2, [1, 2, 9, 9]);
    }
}
