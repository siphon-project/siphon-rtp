//! TS 26.442 `lib_enc/vad_fx.c`: the AMR-WB / EVS voice activity detector (initialisation).

/// `HANGOVER_LONG_FX`: hangover for CNG.
const HANGOVER_LONG_FX: i16 = 10;
/// `HANGOVER_LONG_MUSIC_FX`: hangover of CNG for music.
const HANGOVER_LONG_MUSIC_FX: i16 = 20;
/// `ACTIVE_FRAMES_FX`: consecutive active speech frames necessary to trigger the hangover.
const ACTIVE_FRAMES_FX: i16 = 3;

/// `wb_vad_init_fx`: initialise the VAD's long-term variables.
pub fn wb_vad_init(
    nb_active_frames: &mut i16,
    hangover_cnt: &mut i16,
    lp_speech: &mut i16,
    nb_active_frames_he: &mut i16,
    hangover_cnt_he: &mut i16,
    bcg_flux: &mut i16,
    soft_hangover: &mut i16,
    voiced_burst: &mut i16,
    bcg_flux_init: &mut i16,
    nb_active_frames_he1: &mut i16,
    hangover_cnt_he1: &mut i16,
    l_vad_flag_reg_h: &mut i32,
    l_vad_flag_reg_l: &mut i32,
    l_vad_prim_reg: &mut i32,
    vad_flag_cnt_50: &mut i16,
    vad_prim_cnt_16: &mut i16,
    hangover_cnt_dtx: &mut i16,
    hangover_cnt_music: &mut i16,
) {
    *hangover_cnt = 0;
    *nb_active_frames = ACTIVE_FRAMES_FX; // is set to max (-> start with hangover)
    *lp_speech = 11520;
    *l_vad_flag_reg_h = 0;
    *l_vad_flag_reg_l = 0;
    *l_vad_prim_reg = 0;
    *vad_flag_cnt_50 = 0;
    *vad_prim_cnt_16 = 0;
    *hangover_cnt_dtx = HANGOVER_LONG_FX;
    *hangover_cnt_music = HANGOVER_LONG_MUSIC_FX;
    *hangover_cnt_he = 0;
    *nb_active_frames_he = ACTIVE_FRAMES_FX;
    *bcg_flux = 1120;
    *soft_hangover = 0;
    *voiced_burst = 0;
    *bcg_flux_init = 50;
    *nb_active_frames_he1 = ACTIVE_FRAMES_FX;
    *hangover_cnt_he1 = 0;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_with_the_hangover_active_and_the_registers_clear() {
        let mut v = [7i16; 15];
        let mut r = [7i32; 3];
        let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o] = &mut v;
        let [r0, r1, r2] = &mut r;
        wb_vad_init(a, b, c, d, e, f, g, h, i, j, k, r0, r1, r2, l, m, n, o);
        assert_eq!(r, [0; 3]);
        assert_eq!((v[0], v[1]), (ACTIVE_FRAMES_FX, 0));
        assert_eq!(v[2], 11520);
    }
}
