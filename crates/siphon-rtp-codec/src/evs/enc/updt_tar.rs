//! Update of the target vector for the codebook search (TS 26.442 `lib_enc/updt_tar_fx.c`).

use crate::itu::basic_ops::{extract_h, l_msu, l_mult, l_shl};

/// `updt_tar_fx`: the new target `x2 = x - gain * y` over `l` samples (`gain` in Q14, `y` the
/// filtered adaptive codebook vector). `x` and `x2` are distinct buffers here; a caller that
/// updates a target in place (the reference passes the same pointer twice) passes a copy of it as
/// `x`, which gives the same result because each sample only depends on itself.
pub fn updt_tar(x: &[i16], x2: &mut [i16], y: &[i16], gain: i16, l: i16) {
    for i in 0..l.max(0) as usize {
        // x2[i] = x[i] - gain * y[i]
        let mut l_tmp = l_mult(x[i], 16384);
        l_tmp = l_msu(l_tmp, y[i], gain);
        x2[i] = extract_h(l_shl(l_tmp, 1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subtracts_the_scaled_filtered_vector_from_the_target() {
        let x = [1000i16, -2000, 0, 32767];
        let y = [500i16, 500, 500, -32768];
        let mut x2 = [0i16; 4];
        // gain 0.5 in Q14
        updt_tar(&x, &mut x2, &y, 8192, 4);
        assert_eq!(x2, [750, -2250, -250, 32767]);
    }

    #[test]
    fn zero_gain_keeps_the_target() {
        let x = [123i16, -456, 789];
        let mut x2 = [0i16; 3];
        updt_tar(&x, &mut x2, &[9, 9, 9], 0, 3);
        assert_eq!(x2, x);
    }

    #[test]
    fn only_the_first_l_samples_are_written() {
        let mut x2 = [7i16; 4];
        updt_tar(&[1, 2, 3, 4], &mut x2, &[0; 4], 0, 2);
        assert_eq!(x2, [1, 2, 7, 7]);
    }
}
