//! TS 26.442 `lib_enc/gp_clip_fx.c`: gain of pitch clipping memory (initialisation).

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialises_the_six_memory_words() {
        let mut mem = [i16::MAX; 6];
        init_gp_clip(&mut mem);
        assert_eq!(mem, [DIST_ISF_MAX, GAIN_PIT_MIN, 0, 0, 0, 13107]);
    }
}
