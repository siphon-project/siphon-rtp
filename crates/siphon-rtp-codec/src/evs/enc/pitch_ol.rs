//! TS 26.442 `lib_enc/pitch_ol.c`: open-loop pitch analysis (initialisation).

/// `pitch_ol_init_fx`: reset the open-loop pitch memories.
pub fn pitch_ol_init(
    old_thres: &mut i16,
    old_pitch: &mut i16,
    delta_pit: &mut i16,
    old_corr: &mut i16,
) {
    *old_thres = 0;
    *old_pitch = 0;
    *delta_pit = 0;
    *old_corr = 0;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clears_every_memory() {
        let (mut a, mut b, mut c, mut d) = (1, 2, 3, 4);
        pitch_ol_init(&mut a, &mut b, &mut c, &mut d);
        assert_eq!([a, b, c, d], [0; 4]);
    }
}
