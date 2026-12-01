//! TS 26.442 `lib_enc/updt_tar_fx.c`: update of the target vector for the codebook search.

use crate::itu::basic_ops::{extract_h, l_msu, l_mult, l_shl};

/// `updt_tar_fx`: `x2[i] = x[i] - gain·y[i]` for `i in 0..l`; `x` is the old target (for the pitch
/// search), `y` the filtered adaptive codebook vector and `gain` the adaptive codebook gain.
pub fn updt_tar(x: &[i16], x2: &mut [i16], y: &[i16], gain: i16, l: i16) {
    for i in 0..l.max(0) as usize {
        let mut l_tmp = l_mult(x[i], 16384);
        l_tmp = l_msu(l_tmp, y[i], gain);
        x2[i] = extract_h(l_shl(l_tmp, 1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subtracts_the_scaled_filtered_vector() {
        let x = [1000i16, -2000, 300];
        let y = [100i16, 200, -300];
        let mut x2 = [0i16; 3];
        // gain 1.0 in Q14: x2 = x - y
        updt_tar(&x, &mut x2, &y, 16384, 3);
        assert_eq!(x2, [900, -2200, 600]);
    }

    #[test]
    fn zero_gain_copies_the_target() {
        let x = [5i16, -6, 7, 8];
        let mut x2 = [0i16; 4];
        updt_tar(&x, &mut x2, &[1, 2, 3, 4], 0, 4);
        assert_eq!(x2, x);
    }
}
